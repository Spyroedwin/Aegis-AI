import pickle
import numpy as np
import os
from datetime import datetime

MODEL_DIR = "app/ml/models"
os.makedirs(MODEL_DIR, exist_ok=True)

class RLAgent:
    def __init__(self):
        self.q_table = {}
        self.learning_rate = 0.1
        self.discount_factor = 0.95
        self.epsilon = 0.1
        self.version = "v1.0"
        self.last_retrain = datetime.utcnow()
        self.rewards = []
        
        # Actions the agent can take
        self.actions = [
            "block_ip",
            "rate_limit", 
            "isolate_host",
            "alert_admin",
            "none"
        ]
        
        # Load existing q_table if exists
        self.load()

    def get_state(self, attack_type: str, risk_score: float, severity: str) -> str:
        risk_bucket = "low" if risk_score < 0.4 else "medium" if risk_score < 0.7 else "high"
        return f"{attack_type}_{risk_bucket}_{severity}"

    def choose_action(self, state: str) -> str:
        if np.random.random() < self.epsilon:
            return np.random.choice(self.actions)
        if state not in self.q_table:
            self.q_table[state] = {a: 0.0 for a in self.actions}
        return max(self.q_table[state], key=self.q_table[state].get)

    def update(self, state: str, action: str, reward: float, next_state: str):
        if state not in self.q_table:
            self.q_table[state] = {a: 0.0 for a in self.actions}
        if next_state not in self.q_table:
            self.q_table[next_state] = {a: 0.0 for a in self.actions}

        current_q = self.q_table[state][action]
        max_next_q = max(self.q_table[next_state].values())
        new_q = current_q + self.learning_rate * (reward + self.discount_factor * max_next_q - current_q)
        self.q_table[state][action] = new_q
        self.rewards.append(reward)

    def reward(self, approved: bool, action: str, attack_type: str) -> float:
        if approved:
            # Reward correct responses
            correct_map = {
                "brute_force": "block_ip",
                "port_scan":   "block_ip",
                "dos":         "rate_limit",
                "c2":          "isolate_host",
                "malware":     "isolate_host",
                "insider":     "alert_admin",
                "normal":      "none"
            }
            return 1.0 if correct_map.get(attack_type) == action else 0.3
        else:
            return -1.0  # Punishment for denied actions

    def save(self):
        with open(f"{MODEL_DIR}/rl_agent.pkl", "wb") as f:
            pickle.dump({
                "q_table": self.q_table,
                "version": self.version,
                "last_retrain": self.last_retrain,
                "rewards": self.rewards
            }, f)
        print(f"✅ RL Agent saved — version {self.version}")

    def load(self):
        try:
            with open(f"{MODEL_DIR}/rl_agent.pkl", "rb") as f:
                data = pickle.load(f)
                self.q_table     = data["q_table"]
                self.version     = data["version"]
                self.last_retrain = data["last_retrain"]
                self.rewards     = data["rewards"]
            print(f"✅ RL Agent loaded — version {self.version}")
        except:
            print("⚠️ No existing RL agent found, starting fresh")

    def retrain(self):
        self.version = f"v{float(self.version[1:]) + 0.1:.1f}"
        self.last_retrain = datetime.utcnow()
        self.epsilon = max(0.01, self.epsilon * 0.9)
        self.save()
        print(f"✅ RL Agent retrained — new version {self.version}")

    def stats(self):
        avg_reward = sum(self.rewards[-100:]) / max(len(self.rewards[-100:]), 1)
        return {
            "version": self.version,
            "last_retrain": self.last_retrain.isoformat(),
            "total_decisions": len(self.rewards),
            "avg_reward_last_100": round(avg_reward, 3),
            "states_learned": len(self.q_table),
            "epsilon": self.epsilon
        }

# Global instance
rl_agent = RLAgent()
