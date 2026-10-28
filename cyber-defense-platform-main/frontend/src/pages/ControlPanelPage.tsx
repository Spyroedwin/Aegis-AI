// src/pages/ControlPanelPage.tsx
import { useEffect, useRef, useState } from "react";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { getRules, toggleRule as apiToggleRule } from "../api/rules";
import { toggleTraining as apiToggleTraining } from "../api/ai";
import { getModelStats } from "../api/modelApi";
import type { Rule as ApiRule } from "../types/rules";

/* ── Types ── */
type TriggerType =
  | "dos"
  | "bruteforce"
  | "scan"
  | "c2"
  | "malware"
  | "insider"
  | "honeypot"
  | "anomaly";
type RuleAction =
  | "block_ip"
  | "honeypot_redirect"
  | "counter_scan"
  | "alert_only";

interface Rule {
  id: string;
  name: string;
  trigger_type: TriggerType;
  action: RuleAction;
  enabled: boolean;
  require_hitl: boolean;
  auto_generated: boolean;
}

type PseudoAttack =
  | "fingerprint"
  | "recon"
  | "counter_scan"
  | "attribution_tracer"
  | "honeypot_redirect";

interface PseudoAttackDef {
  id: PseudoAttack;
  label: string;
  desc: string;
  risk: "low" | "medium" | "high";
}

/* ── Mock data ── */
const MOCK_RULES: Rule[] = [
  {
    id: crypto.randomUUID(),
    name: "Block DoS Source",
    trigger_type: "dos",
    action: "block_ip",
    enabled: true,
    require_hitl: false,
    auto_generated: false,
  },
  {
    id: crypto.randomUUID(),
    name: "Brute Force → Honeypot",
    trigger_type: "bruteforce",
    action: "honeypot_redirect",
    enabled: true,
    require_hitl: true,
    auto_generated: false,
  },
  {
    id: crypto.randomUUID(),
    name: "Port Scan Counter",
    trigger_type: "scan",
    action: "counter_scan",
    enabled: false,
    require_hitl: true,
    auto_generated: false,
  },
  {
    id: crypto.randomUUID(),
    name: "C2 Beacon Block",
    trigger_type: "c2",
    action: "block_ip",
    enabled: true,
    require_hitl: false,
    auto_generated: true,
  },
  {
    id: crypto.randomUUID(),
    name: "Malware Alert Only",
    trigger_type: "malware",
    action: "alert_only",
    enabled: true,
    require_hitl: false,
    auto_generated: false,
  },
  {
    id: crypto.randomUUID(),
    name: "Insider → Alert",
    trigger_type: "insider",
    action: "alert_only",
    enabled: true,
    require_hitl: true,
    auto_generated: false,
  },
  {
    id: crypto.randomUUID(),
    name: "Honeypot Hit → Block",
    trigger_type: "honeypot",
    action: "block_ip",
    enabled: false,
    require_hitl: true,
    auto_generated: true,
  },
  {
    id: crypto.randomUUID(),
    name: "Anomaly → Honeypot",
    trigger_type: "anomaly",
    action: "honeypot_redirect",
    enabled: true,
    require_hitl: true,
    auto_generated: true,
  },
];

const PSEUDO_ATTACKS: PseudoAttackDef[] = [
  {
    id: "fingerprint",
    label: "Fingerprint",
    desc: "OS + service fingerprinting on target",
    risk: "low",
  },
  {
    id: "recon",
    label: "Recon Scan",
    desc: "Network reconnaissance on attacker subnet",
    risk: "low",
  },
  {
    id: "counter_scan",
    label: "Counter Scan",
    desc: "Active port scan back on source IP",
    risk: "medium",
  },
  {
    id: "attribution_tracer",
    label: "Attribution Tracer",
    desc: "Trace attack origin across hop nodes",
    risk: "medium",
  },
  {
    id: "honeypot_redirect",
    label: "Honeypot Redirect",
    desc: "Force attacker into isolated honeypot network",
    risk: "high",
  },
];

const TRIGGER_COLORS: Record<string, string> = {
  dos: "var(--danger)",
  brute_force: "var(--warn)",
  port_scan: "var(--info)",
  c2: "var(--warn)",
  malware: "var(--danger)",
  insider: "var(--accent)",
  honeypot: "var(--accent)",
  anomaly: "var(--accent)",
};

const ACTION_LABELS: Record<RuleAction, string> = {
  block_ip: "Block IP",
  honeypot_redirect: "→ Honeypot",
  counter_scan: "Counter Scan",
  alert_only: "Alert Only",
};

const RISK_COLORS = {
  low: "var(--accent)",
  medium: "var(--warn)",
  high: "var(--danger)",
};

/* ── Toggle switch ── */
function Toggle({
  enabled,
  onChange,
}: {
  enabled: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <button
      className={`cp-toggle ${enabled ? "cp-toggle-on" : ""}`}
      onClick={() => onChange(!enabled)}
      role="switch"
      aria-checked={enabled}
    >
      <span className="cp-toggle-thumb" />
    </button>
  );
}

/* ── HITL gate modal ── */
function HitlGateModal({
  action,
  onConfirm,
  onCancel,
}: {
  action: PseudoAttackDef;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="cp-modal-overlay">
      <div className="cp-modal">
        <div className="cp-modal-header">
          <span className="cp-modal-icon">⚠</span>
          <div>
            <p className="cp-modal-title">HITL Approval Required</p>
            <p className="cp-modal-sub">
              This action requires operator confirmation
            </p>
          </div>
        </div>
        <div className="cp-modal-body">
          <p className="cp-modal-action">{action.label}</p>
          <p className="cp-modal-desc">{action.desc}</p>
          <div className="cp-modal-risk">
            <span>Risk level</span>
            <span style={{ color: RISK_COLORS[action.risk], fontWeight: 700 }}>
              {action.risk.toUpperCase()}
            </span>
          </div>
        </div>
        <div className="cp-modal-footer">
          <button className="cp-modal-cancel" onClick={onCancel}>
            Cancel
          </button>
          <button className="cp-modal-confirm" onClick={onConfirm}>
            Queue for Approval →
          </button>
        </div>
      </div>
    </div>
  );
}

/* ── Main page ── */
const TRAINING_KEY = "cp_training_active";

/* ── RL Agent Test Panel ──────────────────────────────────────────────── */
interface RlTestPanelProps {
  trainingActive: boolean;
  addToast: (msg: string, type?: "success" | "info") => void;
}

type RlResult = {
  input: { src_port: number; dst_port: number; severity: string };
  predicted: string;
  confidence: number;
  feedback: "correct" | "wrong" | null;
  id: string;
};

const SEVERITY_OPTS = ["low", "medium", "high", "critical"];
const BASE_URL_RL = import.meta.env.VITE_API_URL ?? "http://localhost:8000/v1";

function RlTestPanel({ trainingActive, addToast }: RlTestPanelProps) {
  const [srcPort, setSrcPort] = useState(4444);
  const [dstPort, setDstPort] = useState(22);
  const [severity, setSeverity] = useState("high");
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<RlResult[]>([]);
  const [expanded, setExpanded] = useState(false);
  const logRef = useRef<HTMLDivElement>(null);

  async function runPrediction() {
    setLoading(true);
    try {
      let predicted = "unknown";
      let confidence = 0;

      if (!IS_MOCK_AUTH) {
        const token =
          sessionStorage.getItem("token") ??
          localStorage.getItem("token") ??
          "";
        const res = await fetch(`${BASE_URL_RL}/model/predict`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            src_port: srcPort,
            dst_port: dstPort,
            severity,
            confidence: 0.75,
          }),
        });
        if (res.ok) {
          const data = await res.json();
          predicted = data.predicted_class ?? data.prediction ?? "unknown";
          confidence = data.confidence ?? data.probability ?? 0.75;
        }
      } else {
        // Mock prediction based on port heuristics
        await new Promise((r) => setTimeout(r, 420));
        const portMap: Record<number, string> = {
          22: "bruteforce",
          80: "dos",
          443: "dos",
          3389: "bruteforce",
          4444: "c2",
          6666: "c2",
          53: "scan",
        };
        predicted =
          portMap[dstPort] ??
          (severity === "critical"
            ? "c2"
            : severity === "high"
              ? "bruteforce"
              : "anomaly");
        confidence = 0.72 + Math.random() * 0.22;
      }

      const entry: RlResult = {
        id: crypto.randomUUID(),
        input: { src_port: srcPort, dst_port: dstPort, severity },
        predicted,
        confidence,
        feedback: null,
      };
      setResults((prev) => [entry, ...prev].slice(0, 20));
      setTimeout(
        () => logRef.current?.scrollTo({ top: 0, behavior: "smooth" }),
        50,
      );
    } catch {
      addToast("Prediction request failed", "info");
    } finally {
      setLoading(false);
    }
  }

  async function sendFeedback(id: string, correct: boolean) {
    setResults((prev) =>
      prev.map((r) =>
        r.id === id ? { ...r, feedback: correct ? "correct" : "wrong" } : r,
      ),
    );
    addToast(
      correct
        ? "✓ Positive feedback sent to RL agent"
        : "✗ Negative feedback sent — model will adjust",
      correct ? "success" : "info",
    );

    if (!IS_MOCK_AUTH) {
      try {
        const token =
          sessionStorage.getItem("token") ??
          localStorage.getItem("token") ??
          "";
        await fetch(`${BASE_URL_RL}/model/feedback`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            correct,
            ...results.find((r) => r.id === id)?.input,
          }),
        });
      } catch {
        /* fire-and-forget */
      }
    }
  }

  const correctCount = results.filter((r) => r.feedback === "correct").length;
  const wrongCount = results.filter((r) => r.feedback === "wrong").length;
  const ratedCount = correctCount + wrongCount;

  return (
    <div className="cp-card">
      <div
        className="cp-card-header"
        style={{ cursor: "pointer" }}
        onClick={() => setExpanded((e) => !e)}
      >
        <div className="cp-card-title-row">
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="var(--accent)"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M12 2L2 7l10 5 10-5-10-5z" />
            <path d="M2 17l10 5 10-5" />
            <path d="M2 12l10 5 10-5" />
          </svg>
          <span className="cp-card-label">RL Agent — Live Test</span>
          {!trainingActive && (
            <span
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: 10,
                color: "var(--warn)",
                border: "1px solid rgba(212,134,10,0.3)",
                padding: "1px 6px",
                borderRadius: 2,
                marginLeft: 6,
              }}
            >
              TRAINING PAUSED
            </span>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {ratedCount > 0 && (
            <span
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: 10,
                color: "var(--text-muted)",
              }}
            >
              <span style={{ color: "var(--success, #22c55e)" }}>
                {correctCount}✓
              </span>
              {" / "}
              <span style={{ color: "var(--danger)" }}>{wrongCount}✗</span>
              {" rated"}
            </span>
          )}
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 11,
              color: "var(--text-soft)",
              transform: expanded ? "rotate(90deg)" : "none",
              display: "inline-block",
              transition: "transform 0.15s",
            }}
          >
            ▶
          </span>
        </div>
      </div>

      {expanded && (
        <div
          style={{
            padding: "14px 16px",
            display: "flex",
            flexDirection: "column",
            gap: 14,
          }}
        >
          <p
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 10,
              color: "var(--text-muted)",
              margin: 0,
              lineHeight: 1.6,
            }}
          >
            Send a synthetic event to the ML model and rate the prediction.
            Feedback is routed to the RL reward loop — correct predictions
            reinforce the model, wrong ones trigger adjustment.
          </p>

          {/* Input row */}
          <div
            style={{
              display: "flex",
              gap: 10,
              flexWrap: "wrap",
              alignItems: "flex-end",
            }}
          >
            {[
              { label: "SRC PORT", value: srcPort, set: setSrcPort },
              { label: "DST PORT", value: dstPort, set: setDstPort },
            ].map(({ label, value, set }) => (
              <div
                key={label}
                style={{ display: "flex", flexDirection: "column", gap: 4 }}
              >
                <span
                  style={{
                    fontFamily: "var(--font-mono)",
                    fontSize: 11,
                    letterSpacing: "0.12em",
                    color: "var(--text-muted)",
                    textTransform: "uppercase",
                  }}
                >
                  {label}
                </span>
                <input
                  type="number"
                  value={value}
                  min={1}
                  max={65535}
                  onChange={(e) => set(Number(e.target.value))}
                  style={{
                    width: 80,
                    background: "var(--bg-base)",
                    border: "1px solid var(--border-subtle)",
                    color: "var(--text-body)",
                    fontFamily: "var(--font-mono)",
                    fontSize: 11,
                    padding: "5px 8px",
                    borderRadius: 2,
                    outline: "none",
                  }}
                />
              </div>
            ))}
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                  letterSpacing: "0.12em",
                  color: "var(--text-muted)",
                  textTransform: "uppercase",
                }}
              >
                SEVERITY
              </span>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                style={{
                  background: "var(--bg-base)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-body)",
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                  padding: "5px 8px",
                  borderRadius: 2,
                  outline: "none",
                }}
              >
                {SEVERITY_OPTS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <button
              onClick={runPrediction}
              disabled={loading}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 6,
                fontFamily: "var(--font-mono)",
                fontSize: 11,
                fontWeight: 700,
                letterSpacing: "0.1em",
                textTransform: "uppercase",
                padding: "6px 14px",
                borderRadius: 2,
                cursor: loading ? "wait" : "pointer",
                background: "rgba(0,212,232,0.08)",
                border: "1px solid rgba(0,212,232,0.3)",
                color: "var(--accent)",
                transition: "background 0.15s",
                opacity: loading ? 0.6 : 1,
              }}
            >
              {loading ? (
                <span
                  style={{
                    width: 9,
                    height: 9,
                    borderRadius: "50%",
                    border: "2px solid rgba(0,212,232,0.2)",
                    borderTopColor: "var(--accent)",
                    animation: "fpSpin 0.7s linear infinite",
                    display: "inline-block",
                  }}
                />
              ) : (
                "▶"
              )}
              Run Predict
            </button>
          </div>

          {/* Results log */}
          {results.length > 0 && (
            <div
              ref={logRef}
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 8,
                maxHeight: 280,
                overflowY: "auto",
              }}
            >
              {results.map((r) => (
                <div
                  key={r.id}
                  style={{
                    background: "var(--bg-base)",
                    border: `1px solid ${r.feedback === "correct" ? "rgba(34,197,94,0.25)" : r.feedback === "wrong" ? "rgba(224,60,82,0.25)" : "var(--border-subtle)"}`,
                    borderRadius: 2,
                    padding: "10px 12px",
                    display: "flex",
                    alignItems: "center",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div
                    style={{
                      flex: 1,
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        flexWrap: "wrap",
                      }}
                    >
                      <span
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 10,
                          color: "var(--text-muted)",
                        }}
                      >
                        :{r.input.src_port} → :{r.input.dst_port}
                      </span>
                      <span
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 11,
                          textTransform: "uppercase",
                          padding: "1px 5px",
                          borderRadius: 2,
                          border: `1px solid rgba(212,134,10,0.3)`,
                          color: "var(--warn)",
                          background: "rgba(212,134,10,0.06)",
                        }}
                      >
                        {r.input.severity}
                      </span>
                      <span
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 11,
                          fontWeight: 700,
                          color: "var(--text-body)",
                        }}
                      >
                        → {r.predicted}
                      </span>
                      <span
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 10,
                          color:
                            r.confidence > 0.85
                              ? "var(--accent)"
                              : r.confidence > 0.7
                                ? "var(--warn)"
                                : "var(--danger)",
                        }}
                      >
                        {(r.confidence * 100).toFixed(1)}%
                      </span>
                    </div>
                  </div>
                  {r.feedback === null ? (
                    <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                      <button
                        onClick={() => sendFeedback(r.id, true)}
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 10,
                          fontWeight: 700,
                          padding: "4px 10px",
                          borderRadius: 2,
                          cursor: "pointer",
                          background: "rgba(34,197,94,0.08)",
                          border: "1px solid rgba(34,197,94,0.3)",
                          color: "#22c55e",
                          letterSpacing: "0.08em",
                        }}
                      >
                        ✓ Correct
                      </button>
                      <button
                        onClick={() => sendFeedback(r.id, false)}
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: 10,
                          fontWeight: 700,
                          padding: "4px 10px",
                          borderRadius: 2,
                          cursor: "pointer",
                          background: "rgba(224,60,82,0.08)",
                          border: "1px solid rgba(224,60,82,0.3)",
                          color: "var(--danger)",
                          letterSpacing: "0.08em",
                        }}
                      >
                        ✗ Wrong
                      </button>
                    </div>
                  ) : (
                    <span
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: 10,
                        color:
                          r.feedback === "correct"
                            ? "#22c55e"
                            : "var(--danger)",
                        flexShrink: 0,
                      }}
                    >
                      {r.feedback === "correct"
                        ? "✓ Reinforced"
                        : "✗ Penalised"}
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}

          {results.length === 0 && (
            <div
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: 10,
                color: "var(--text-soft)",
                textAlign: "center",
                padding: "16px 0",
              }}
            >
              No predictions yet — set ports and run a test
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ControlPanelPage() {
  const [rules, setRules] = useState<Rule[]>(MOCK_RULES);
  const [trainingActive, setTraining] = useState<boolean>(() => {
    try {
      const stored = sessionStorage.getItem(TRAINING_KEY);
      return stored === "true";
    } catch {
      return false;
    }
  });
  const [trainingMeta, setTrainingMeta] = useState<{
    last: string | null;
    next: string | null;
  }>({ last: null, next: null });
  const [queuedAttack, setQueuedAttack] = useState<PseudoAttackDef | null>(
    null,
  );

  useEffect(() => {
    if (IS_MOCK_AUTH) return;
    // Load real rules
    getRules()
      .then((res) => {
        if (res.data.length > 0)
          setRules(
            res.data.map((r: ApiRule) => ({
              id: String(r.id),
              name: r.name,
              trigger_type: r.trigger_type as TriggerType,
              action: r.action as Rule["action"],
              enabled: r.enabled,
              require_hitl: r.require_hitl,
              auto_generated: r.auto_generated,
            })),
          );
      })
      .catch(() => {
        /* keep mock rules as fallback */
      });
    // Load training status
    getModelStats()
      .then((s) => {
        setTraining(s.training_active);
        setTrainingMeta({ last: s.last_retrain ?? null, next: null });
      })
      .catch(() => {});
  }, []);
  const [toasts, setToasts] = useState<
    { id: string; msg: string; type: "success" | "info" }[]
  >([]);

  function addToast(msg: string, type: "success" | "info" = "success") {
    const id = crypto.randomUUID();
    setToasts((p) => [...p, { id, msg, type }]);
    setTimeout(() => setToasts((p) => p.filter((t) => t.id !== id)), 3500);
  }

  async function toggleRule(id: string, enabled: boolean) {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, enabled } : r)));
    addToast(`Rule ${enabled ? "enabled" : "disabled"}`, "info");
    if (!IS_MOCK_AUTH) {
      try {
        await apiToggleRule(id, enabled);
      } catch {
        setRules((prev) =>
          prev.map((r) => (r.id === id ? { ...r, enabled: !enabled } : r)),
        );
      }
    }
  }

  async function toggleTraining(active: boolean) {
    setTraining(active);
    try {
      sessionStorage.setItem(TRAINING_KEY, String(active));
    } catch {
      /* ignore */
    }
    addToast(
      `AI training ${active ? "started" : "paused"}`,
      active ? "success" : "info",
    );
    if (!IS_MOCK_AUTH) {
      try {
        const res = await apiToggleTraining(active);
        // Update training panel with real retrain times
        setTrainingMeta({ last: res.last_retrain, next: res.next_retrain });
      } catch {
        setTraining(!active);
        try {
          sessionStorage.setItem(TRAINING_KEY, String(!active));
        } catch {
          /* ignore */
        }
      }
    }
  }

  function handlePseudoAttack(attack: PseudoAttackDef) {
    setQueuedAttack(attack);
  }

  function confirmAttack() {
    if (!queuedAttack) return;
    addToast(`${queuedAttack.label} queued for HITL approval`);
    setQueuedAttack(null);
    // Pseudo-attack dispatch endpoint not yet implemented in backend.
    // When ready: POST /hitl with { action: queuedAttack.id, target, risk_score }
    // For now the toast confirms operator intent; action appears in HITL queue
    // once the decision engine endpoint is wired.
  }

  return (
    <>
      <style>{CSS}</style>

      {/* HITL gate modal */}
      {queuedAttack && (
        <HitlGateModal
          action={queuedAttack}
          onConfirm={confirmAttack}
          onCancel={() => setQueuedAttack(null)}
        />
      )}

      {/* toasts */}
      <div className="cp-toasts">
        {toasts.map((t) => (
          <div key={t.id} className={`cp-toast cp-toast-${t.type}`}>
            {t.msg}
          </div>
        ))}
      </div>

      <div className="cp-root">
        {/* header */}
        <div className="cp-header">
          <div>
            <h1 className="cp-title">Control Panel</h1>
            <p className="cp-sub">
              Rules · AI training · Pseudo-attack library
            </p>
          </div>
          <span className="cp-admin-badge">⚙ Admin only</span>
        </div>

        {/* ── AI TRAINING TOGGLE ── */}
        <div className="cp-card">
          <div className="cp-card-header">
            <div className="cp-card-title-row">
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
              </svg>
              <span className="cp-card-label">AI Model Training</span>
            </div>
            <Toggle enabled={trainingActive} onChange={toggleTraining} />
          </div>
          <div className="cp-training-body">
            <div className="cp-training-stat">
              <span className="cp-ts-label">Status</span>
              <span
                className={`cp-ts-val ${trainingActive ? "cp-ts-active" : "cp-ts-idle"}`}
              >
                {trainingActive ? "● Training" : "○ Idle"}
              </span>
            </div>
            <div className="cp-training-stat">
              <span className="cp-ts-label">Model version</span>
              <span className="cp-ts-val cp-mono">xgb-v2.4.1</span>
            </div>
            <div className="cp-training-stat">
              <span className="cp-ts-label">Last retrain</span>
              <span className="cp-ts-val cp-mono">
                {trainingMeta.last
                  ? new Date(trainingMeta.last).toLocaleString(undefined, {
                      month: "short",
                      day: "numeric",
                      hour: "2-digit",
                      minute: "2-digit",
                    })
                  : "—"}
              </span>
            </div>
            <div className="cp-training-stat">
              <span className="cp-ts-label">Next retrain</span>
              <span className="cp-ts-val cp-mono">
                {trainingMeta.next
                  ? new Date(trainingMeta.next).toLocaleString(undefined, {
                      month: "short",
                      day: "numeric",
                      hour: "2-digit",
                      minute: "2-digit",
                    })
                  : trainingActive
                    ? "In progress…"
                    : "—"}
              </span>
            </div>
          </div>
        </div>

        {/* ── RL AGENT TEST ── */}
        <RlTestPanel trainingActive={trainingActive} addToast={addToast} />

        {/* ── RESPONSE RULES ── */}
        <div className="cp-card">
          <div className="cp-card-header">
            <div className="cp-card-title-row">
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <line x1="8" y1="6" x2="21" y2="6" />
                <line x1="8" y1="12" x2="21" y2="12" />
                <line x1="8" y1="18" x2="21" y2="18" />
                <line x1="3" y1="6" x2="3.01" y2="6" />
                <line x1="3" y1="12" x2="3.01" y2="12" />
                <line x1="3" y1="18" x2="3.01" y2="18" />
              </svg>
              <span className="cp-card-label">Response Rules</span>
            </div>
            <span className="cp-rule-count">
              {rules.filter((r) => r.enabled).length} / {rules.length} active
            </span>
          </div>

          <div className="cp-rules-list">
            {/* column headers */}
            <div className="cp-rules-head">
              <span>Rule</span>
              <span>Trigger</span>
              <span>Action</span>
              <span>HITL</span>
              <span>Source</span>
              <span>Enable</span>
            </div>

            {rules.map((rule) => (
              <div
                key={rule.id}
                className={`cp-rule-row ${!rule.enabled ? "cp-rule-disabled" : ""}`}
              >
                <span className="cp-rule-name">{rule.name}</span>

                <span
                  className="cp-rule-trigger"
                  style={{
                    color: TRIGGER_COLORS[rule.trigger_type],
                    borderColor: `${TRIGGER_COLORS[rule.trigger_type]}33`,
                  }}
                >
                  {rule.trigger_type}
                </span>

                <span className="cp-rule-action">
                  {ACTION_LABELS[rule.action]}
                </span>

                <span
                  className={`cp-rule-hitl ${rule.require_hitl ? "cp-hitl-yes" : "cp-hitl-no"}`}
                >
                  {rule.require_hitl ? "Required" : "Auto"}
                </span>

                <span
                  className={`cp-rule-source ${rule.auto_generated ? "cp-src-ai" : "cp-src-manual"}`}
                >
                  {rule.auto_generated ? "AI" : "Manual"}
                </span>

                <Toggle
                  enabled={rule.enabled}
                  onChange={(v) => toggleRule(rule.id, v)}
                />
              </div>
            ))}
          </div>
        </div>

        {/* ── PSEUDO-ATTACK LIBRARY ── */}
        <div className="cp-card">
          <div className="cp-card-header">
            <div className="cp-card-title-row">
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--danger)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
              </svg>
              <span className="cp-card-label">Pseudo-Attack Library</span>
              <span className="cp-hitl-pill">All HITL-gated</span>
            </div>
          </div>

          <p className="cp-attack-warning">
            ⚠ These actions target live network assets. Every action is queued
            to the HITL approval system before execution and written to the
            audit log.
          </p>

          <div className="cp-attack-grid">
            {PSEUDO_ATTACKS.map((attack) => (
              <div key={attack.id} className="cp-attack-card">
                <div className="cp-attack-top">
                  <span className="cp-attack-label">{attack.label}</span>
                  <span
                    className="cp-attack-risk"
                    style={{
                      color: RISK_COLORS[attack.risk],
                      borderColor: `${RISK_COLORS[attack.risk]}33`,
                    }}
                  >
                    {attack.risk}
                  </span>
                </div>
                <p className="cp-attack-desc">{attack.desc}</p>
                <button
                  className="cp-attack-btn"
                  onClick={() => handlePseudoAttack(attack)}
                >
                  Queue → HITL
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}

const CSS = `
.cp-root {
  padding: clamp(20px, 2vw, 32px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 20px;
  box-sizing: border-box;
}

/* header */
.cp-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 12px;
}
.cp-title {
  font-family: var(--font-sans);
  font-size: clamp(22px, 2vw, 30px); font-weight: 700;
  color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.cp-sub {
  font-family: var(--font-mono);
  font-size: 14px; letter-spacing: 0.06em;
  text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}
.cp-admin-badge {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.12em; text-transform: uppercase;
  color: var(--danger); border: 1px solid rgba(224,60,82,0.25);
  background: rgba(224,60,82,0.06); padding: 4px 10px; border-radius: 2px;
}

/* card */
.cp-card {
  background: var(--bg-surface); border: 1px solid var(--border-subtle);
  border-radius: 2px; overflow: hidden;
}
.cp-card-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 16px 20px; border-bottom: 1px solid var(--border-subtle); gap: 12px;
}
.cp-card-title-row { display: flex; align-items: center; gap: 8px; }
.cp-card-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted);
}
.cp-rule-count {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; color: var(--text-soft);
}

/* toggle */
.cp-toggle {
  width: 40px; height: 22px; border-radius: 11px;
  background: var(--border-subtle); border: 1px solid var(--border-mid);
  position: relative; cursor: pointer; flex-shrink: 0;
  transition: background 0.2s, border-color 0.2s;
}
.cp-toggle-on {
  background: rgba(0,212,232,0.15);
  border-color: rgba(0,212,232,0.4);
}
.cp-toggle-thumb {
  position: absolute; top: 3px; left: 3px;
  width: 14px; height: 14px; border-radius: 50%;
  background: var(--text-dim);
  transition: transform 0.2s, background 0.2s;
}
.cp-toggle-on .cp-toggle-thumb {
  transform: translateX(18px);
  background: var(--accent);
  box-shadow: 0 0 6px rgba(0,212,232,0.5);
}

/* training body */
.cp-training-body {
  display: grid; grid-template-columns: repeat(4, 1fr);
  gap: 1px; background: var(--border-subtle);
}
.cp-training-stat {
  background: var(--bg-surface); padding: 16px 20px;
  display: flex; flex-direction: column; gap: 6px;
}
.cp-ts-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.15em; text-transform: uppercase; color: var(--text-soft);
}
.cp-ts-val {
  font-family: var(--font-sans); font-size: 14px; font-weight: 700; color: var(--text-head);
}
.cp-ts-active { color: var(--accent); }
.cp-ts-idle   { color: var(--text-soft); }
.cp-mono { font-family: var(--font-mono) !important; font-size: 14px !important; }

/* rules */
.cp-rules-list { padding: 0 20px 16px; display: flex; flex-direction: column; gap: 0; }
.cp-rules-head {
  display: grid;
  grid-template-columns: 1fr 100px 120px 90px 80px 60px;
  gap: 12px; padding: 10px 0 8px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
  border-bottom: 1px solid var(--border-subtle);
}
.cp-rule-row {
  display: grid;
  grid-template-columns: 1fr 100px 120px 90px 80px 60px;
  gap: 12px; padding: 11px 0;
  border-bottom: 1px solid rgba(30,42,69,0.4);
  align-items: center; transition: background 0.15s;
}
.cp-rule-row:hover { background: rgba(0,212,232,0.02); margin: 0 -20px; padding: 11px 20px; }
.cp-rule-row:last-child { border-bottom: none; }
.cp-rule-disabled { opacity: 0.45; }
.cp-rule-name {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-head); font-weight: 700;
}
.cp-rule-trigger {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase;
  padding: 2px 7px; border-radius: 2px; border: 1px solid;
  width: fit-content;
}
.cp-rule-action {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-muted);
}
.cp-rule-hitl {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase;
}
.cp-hitl-yes { color: var(--warn); }
.cp-hitl-no  { color: var(--text-soft); }
.cp-rule-source {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; width: fit-content;
}
.cp-src-ai     { color: var(--info); border-color: rgba(59,130,196,0.2); }
.cp-src-manual { color: var(--text-muted); border-color: var(--border-subtle); }

/* pseudo attacks */
.cp-attack-warning {
  margin: 0 20px; padding: 10px 14px;
  background: rgba(224,60,82,0.04); border: 1px solid rgba(224,60,82,0.15);
  border-radius: 2px; font-family: var(--font-mono);
  font-size: 14px; color: var(--danger); letter-spacing: 0.02em; line-height: 1.6;
}
.cp-attack-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 12px; padding: 16px 20px;
}
.cp-attack-card {
  background: var(--bg-raised); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 14px; display: flex; flex-direction: column; gap: 8px;
  transition: border-color 0.2s;
}
.cp-attack-card:hover { border-color: var(--text-soft); }
.cp-attack-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.cp-attack-label {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; color: var(--text-head);
}
.cp-attack-risk {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.cp-attack-desc {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); line-height: 1.6; letter-spacing: 0.02em;
}
.cp-attack-btn {
  margin-top: auto; padding: 7px 12px;
  background: rgba(224,60,82,0.06); border: 1px solid rgba(224,60,82,0.2);
  border-radius: 2px; font-family: var(--font-mono);
  font-size: 14px; font-weight: 700; letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--danger); cursor: pointer;
  transition: background 0.2s, box-shadow 0.2s;
}
.cp-attack-btn:hover {
  background: rgba(224,60,82,0.12);
  box-shadow: 0 0 14px rgba(224,60,82,0.15);
}

.cp-hitl-pill {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--warn); border: 1px solid rgba(212,134,10,0.25);
  background: rgba(212,134,10,0.05); padding: 2px 7px; border-radius: 2px;
}

/* modal */
.cp-modal-overlay {
  position: fixed; inset: 0; background: rgba(8,12,20,0.85);
  display: flex; align-items: center; justify-content: center;
  z-index: 100; backdrop-filter: blur(4px);
  animation: cpFadeIn 0.15s ease both;
}
@keyframes cpFadeIn { from{opacity:0} to{opacity:1} }
.cp-modal {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  width: min(480px, 90vw); overflow: hidden;
  animation: cpSlideUp 0.2s ease both;
}
@keyframes cpSlideUp { from{opacity:0;transform:translateY(12px)} to{opacity:1;transform:translateY(0)} }
.cp-modal-header {
  display: flex; align-items: center; gap: 14px;
  padding: 20px 24px; border-bottom: 1px solid var(--border-subtle);
  background: rgba(224,60,82,0.04);
}
.cp-modal-icon { font-size: 22px; color: var(--warn); flex-shrink: 0; }
.cp-modal-title {
  font-family: var(--font-sans); font-size: 16px;
  font-weight: 700; color: var(--text-head); margin: 0 0 2px;
}
.cp-modal-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; color: var(--text-muted); margin: 0;
}
.cp-modal-body { padding: 20px 24px; display: flex; flex-direction: column; gap: 10px; }
.cp-modal-action {
  font-family: var(--font-sans); font-size: 18px;
  font-weight: 700; color: var(--text-head);
}
.cp-modal-desc {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); line-height: 1.6;
}
.cp-modal-risk {
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 14px; background: var(--bg-raised); border: 1px solid var(--border-subtle); border-radius: 2px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
}
.cp-modal-footer {
  display: flex; gap: 10px; padding: 16px 24px;
  border-top: 1px solid var(--border-subtle);
}
.cp-modal-cancel {
  flex: 1; padding: 10px;
  background: none; border: 1px solid var(--border-subtle); border-radius: 2px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-muted); cursor: pointer; transition: border-color 0.2s, color 0.2s;
}
.cp-modal-cancel:hover { border-color: var(--text-soft); color: var(--text-head); }
.cp-modal-confirm {
  flex: 2; padding: 10px;
  background: rgba(224,60,82,0.1); border: 1px solid rgba(224,60,82,0.3);
  border-radius: 2px; font-family: var(--font-mono);
  font-size: 14px; font-weight: 700; letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--danger); cursor: pointer;
  transition: background 0.2s, box-shadow 0.2s;
}
.cp-modal-confirm:hover {
  background: rgba(224,60,82,0.18);
  box-shadow: 0 0 20px rgba(224,60,82,0.2);
}

/* toasts */
.cp-toasts {
  position: fixed; bottom: 24px; right: 24px;
  display: flex; flex-direction: column; gap: 8px; z-index: 200;
}
.cp-toast {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; padding: 10px 16px; border-radius: 2px;
  border: 1px solid; animation: cpToastIn 0.2s ease both;
  max-width: 320px;
}
@keyframes cpToastIn { from{opacity:0;transform:translateX(12px)} to{opacity:1;transform:translateX(0)} }
.cp-toast-success { color: var(--accent); border-color: rgba(0,212,232,0.25); background: rgba(0,212,232,0.06); }
.cp-toast-info    { color: var(--text-muted); border-color: var(--border-subtle); background: var(--bg-surface); }

@media (max-width: 900px) {
  .cp-training-body { grid-template-columns: 1fr 1fr; }
  .cp-rules-head, .cp-rule-row { grid-template-columns: 1fr 80px 100px 80px 0 50px; }
  .cp-rule-source { display: none; }
}
@media (max-width: 640px) {
  .cp-rules-head, .cp-rule-row { grid-template-columns: 1fr 80px 0 0 0 50px; }
  .cp-rule-action, .cp-rule-hitl, .cp-rule-source { display: none; }
  .cp-training-body { grid-template-columns: 1fr; }
}
`;
