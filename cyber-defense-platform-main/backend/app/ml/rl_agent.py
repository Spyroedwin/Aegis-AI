"""Contextual-bandit / tabular Q agent that learns from analyst approve/deny.

Each alert is an independent single-step decision, so the update target is the
reward itself (terminal transition). The old code bootstrapped from a "next
state" that was just the current state, which is not temporal-difference
learning, and it rebuilt the state with a hard-coded severity at feedback time
so the state it updated never matched the state it had acted in.

Persisted as JSON (atomic write) instead of pickle.
"""
from __future__ import annotations

import json
import logging
import os
import random
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("aegis.rl")
MODEL_DIR = Path(os.getenv("AEGIS_MODEL_DIR", "app/ml/models"))

ACTIONS = ["block_ip", "rate_limit", "isolate_host", "alert_admin", "none"]
# Domain prior: the response analysts are expected to approve per attack type.
PRIOR_ACTION = {
    "brute_force": "block_ip", "port_scan": "block_ip", "dos": "rate_limit",
    "c2": "isolate_host", "malware": "isolate_host", "insider": "alert_admin",
    "anomaly": "alert_admin", "unknown": "alert_admin", "normal": "none",
}
FP_RETRAIN_THRESHOLD = 0.15
FEEDBACK_RETRAIN_EVERY = 50


class RLAgent:
    def __init__(self):
        self._lock = threading.RLock()
        self.q_table: dict[str, dict[str, float]] = {}
        self.learning_rate = 0.1
        self.epsilon = 0.1
        self.version = "v1.0"
        self.last_retrain = datetime.now(timezone.utc)
        self.n_feedback = 0
        self.n_decisions = 0
        self.actions = list(ACTIONS)
        self.recent = deque(maxlen=100)       # analyst verdicts: True=approved
        self.rewards = deque(maxlen=1000)
        self.replay = deque(maxlen=2000)      # (state, action, reward)
        self.load()

    # -- state / policy -----------------------------------------------------
    @staticmethod
    def get_state(attack_type: str, risk_score: float, severity: str) -> str:
        bucket = "low" if risk_score < 0.4 else "medium" if risk_score < 0.7 else "high"
        return f"{attack_type}|{bucket}|{severity}"

    def _row(self, state: str) -> dict[str, float]:
        if state not in self.q_table:
            prior = PRIOR_ACTION.get(state.split("|", 1)[0], "alert_admin")
            self.q_table[state] = {a: (0.5 if a == prior else 0.0) for a in self.actions}
        return self.q_table[state]

    def choose_action(self, state: str) -> tuple[str, bool]:
        """Returns (action, explored). Exploration is epsilon-greedy; callers
        must never auto-execute an explored action."""
        with self._lock:
            self.n_decisions += 1
            if random.random() < self.epsilon:
                return random.choice(self.actions), True
            row = self._row(state)
            return max(row, key=row.get), False

    def reward(self, approved: bool, action: str, attack_type: str) -> float:
        if not approved:
            return -1.0
        return 1.0 if PRIOR_ACTION.get(attack_type) == action else 0.3

    # -- learning -----------------------------------------------------------
    def update(self, state: str, action: str, reward: float):
        with self._lock:
            row = self._row(state)
            row[action] += self.learning_rate * (reward - row[action])
            self.rewards.append(reward)
            self.replay.append((state, action, reward))

    def record_feedback(self, state: str, action: str, approved: bool, attack_type: str) -> bool:
        """Apply an analyst verdict. Returns True if a retrain was triggered."""
        r = self.reward(approved, action, attack_type)
        with self._lock:
            self.update(state, action, r)
            self.recent.append(approved)
            self.n_feedback += 1
            fp_rate = self.fp_rate()
            due = (self.n_feedback % FEEDBACK_RETRAIN_EVERY == 0) or \
                  (len(self.recent) >= 20 and fp_rate > FP_RETRAIN_THRESHOLD)
            if due:
                self.retrain()
            else:
                self.save()
            return due

    def fp_rate(self) -> float:
        """Share of the last <=100 analyst verdicts that were denials."""
        return (sum(1 for a in self.recent if not a) / len(self.recent)) if self.recent else 0.0

    def retrain(self):
        """Replay stored experience (smooths noisy single updates), decay
        exploration, bump the version."""
        with self._lock:
            for _ in range(3):
                for s, a, r in list(self.replay):
                    row = self._row(s)
                    row[a] += self.learning_rate * 0.5 * (r - row[a])
            self.epsilon = max(0.02, self.epsilon * 0.9)
            major, minor = self.version.lstrip("v").split(".")
            self.version = f"v{major}.{int(minor) + 1}"
            self.last_retrain = datetime.now(timezone.utc)
            self.recent.clear()  # fresh window so one bad stretch doesn't retrigger forever
            self.save()
            log.info("RL retrained -> %s (epsilon=%.3f)", self.version, self.epsilon)

    # -- persistence --------------------------------------------------------
    def save(self):
        with self._lock:
            MODEL_DIR.mkdir(parents=True, exist_ok=True)
            tmp = MODEL_DIR / "rl_agent.json.tmp"
            tmp.write_text(json.dumps({
                "q_table": self.q_table, "version": self.version, "epsilon": self.epsilon,
                "last_retrain": self.last_retrain.isoformat(), "n_feedback": self.n_feedback,
                "n_decisions": self.n_decisions, "recent": list(self.recent),
                "rewards": list(self.rewards), "replay": list(self.replay),
            }))
            os.replace(tmp, MODEL_DIR / "rl_agent.json")

    def load(self):
        p = MODEL_DIR / "rl_agent.json"
        if not p.exists():
            log.info("no RL state on disk, starting from domain priors")
            return
        try:
            d = json.loads(p.read_text())
            self.q_table = d["q_table"]; self.version = d["version"]; self.epsilon = d["epsilon"]
            self.last_retrain = datetime.fromisoformat(d["last_retrain"])
            self.n_feedback = d.get("n_feedback", 0); self.n_decisions = d.get("n_decisions", 0)
            self.recent.extend(d.get("recent", [])); self.rewards.extend(d.get("rewards", []))
            self.replay.extend(tuple(x) for x in d.get("replay", []))
        except Exception as e:  # noqa: BLE001
            log.warning("RL state unreadable (%s); starting fresh", e)

    def stats(self) -> dict:
        with self._lock:
            last = list(self.rewards)[-100:]
            return {
                "version": self.version, "last_retrain": self.last_retrain.isoformat(),
                "total_feedback": self.n_feedback, "total_decisions": self.n_decisions,
                "avg_reward_last_100": round(sum(last) / len(last), 3) if last else 0.0,
                "analyst_denial_rate_last_100": round(self.fp_rate(), 3),
                "states_learned": len(self.q_table), "epsilon": round(self.epsilon, 4),
            }


rl_agent = RLAgent()
