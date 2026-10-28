// src/pages/HitlPage.tsx
import { useCallback, useEffect, useRef, useState } from "react";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { getHitlQueue, approveHitlAction, denyHitlAction } from "../api/hitl";
import type { HitlQueueItem } from "../types/hitl";
import { useAegisChat } from "../context/AegisChatContext";

/* ── Display config ── */
type HitlAction = HitlQueueItem["action"];

// FIX 3: Updated to cover all actions the backend actually sends.
// Legacy mock actions retained so mock mode still renders correctly.
const ACTION_LABELS: Record<string, string> = {
  block_ip:          "Block IP",
  rate_limit:        "Rate Limit",
  isolate_host:      "Isolate Host",
  alert_admin:       "Alert Admin",
  none:              "No Action",
  // legacy mock
  counter_scan:      "Counter Scan",
  redirect_honeypot: "Redirect → Honeypot",
  fingerprint:       "Fingerprint",
  recon:             "Recon",
};

const ACTION_COLORS: Record<string, string> = {
  block_ip:          "var(--danger)",
  rate_limit:        "var(--warn)",
  isolate_host:      "var(--danger)",
  alert_admin:       "var(--info)",
  none:              "var(--text-muted)",
  // legacy mock
  counter_scan:      "var(--warn)",
  redirect_honeypot: "var(--accent)",
  fingerprint:       "var(--info)",
  recon:             "var(--warn)",
};

/* ── Mock data ── */
function mockHitlItems(): HitlQueueItem[] {
  const IPS = [
    "203.0.113.45",
    "192.168.1.240",
    "10.0.0.87",
    "172.16.0.33",
    "198.51.100.12",
  ];
  const ACTIONS: HitlAction[] = [
    "block_ip",
    "counter_scan",
    "redirect_honeypot",
    "fingerprint",
    "recon",
  ];
  return Array.from({ length: 6 }, (_, i) => ({
    id: String(i + 1),
    action: ACTIONS[i % ACTIONS.length],
    target: IPS[i % IPS.length],
    risk_score: parseFloat((0.55 + Math.random() * 0.44).toFixed(2)),
    triggered_by: `alert_${100 + i}`,
    expires_at: new Date(Date.now() + (18 - i * 2) * 60 * 1000).toISOString(),
    status: "pending",
  }));
}

/* ── Local state shape (extends queue item with session status) ── */
interface LocalItem extends HitlQueueItem {
  localStatus?: "executing" | "cancelled" | "pending";
  busy?: boolean;
}

/* ── Countdown hook ── */
interface CountdownResult {
  label: string;
  expiring: boolean;
}

function useCountdown(expiresAt: string): CountdownResult {
  const calc = (): CountdownResult => {
    const diff = new Date(expiresAt).getTime() - Date.now();
    if (diff <= 0) return { label: "Expired", expiring: true };
    const m = Math.floor(diff / 60000);
    const s = Math.floor((diff % 60000) / 1000);
    return {
      label: `${m}m ${s.toString().padStart(2, "0")}s`,
      expiring: diff < 5 * 60 * 1000,
    };
  };
  const [result, setResult] = useState<CountdownResult>(calc);
  useEffect(() => {
    const t = setInterval(() => setResult(calc()), 1000);
    return () => clearInterval(t);
  }, [expiresAt]); // eslint-disable-line react-hooks/exhaustive-deps
  return result;
}

/* ── Risk bar ── */
function RiskBar({ score }: { score: number }) {
  const pct = Math.round(score * 100);
  const color = pct >= 80 ? "var(--danger)" : pct >= 60 ? "var(--warn)" : "var(--warn)";
  return (
    <div className="hq-risk-wrap">
      <span className="hq-risk-val" style={{ color }}>
        {pct}
      </span>
      <div className="hq-risk-track">
        <div
          className="hq-risk-fill"
          style={{ width: `${pct}%`, background: color }}
        />
      </div>
    </div>
  );
}

/* ── Single queue row ── */
function HitlRow({
  item,
  onApprove,
  onDeny,
}: {
  item: LocalItem;
  onApprove: (id: string, note: string) => Promise<void>;
  onDeny: (id: string, reason: string) => Promise<void>;
}) {
  const { sendPrompt, setAlertContext } = useAegisChat();
  const { label: countdown, expiring } = useCountdown(item.expires_at);
  const [note, setNote] = useState("");
  const [reason, setReason] = useState("");
  const [expanded, setExpanded] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const status = item.localStatus ?? item.status;
  const color = ACTION_COLORS[item.action] ?? "var(--text-muted)";

  async function handleApprove() {
    setErr(null);
    try {
      await onApprove(String(item.id), note);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Approve failed");
    }
  }

  async function handleDeny() {
    if (!reason.trim()) {
      setExpanded(true);
      return;
    }
    setErr(null);
    try {
      await onDeny(String(item.id), reason);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Deny failed");
    }
  }

  return (
    <div
      className={`hq-row ${status !== "pending" ? "hq-row-done" : ""}`}
      style={{ borderLeftColor: color }}
    >
      <div className="hq-row-main">
        <div className="hq-row-left">
          <span
            className="hq-action-badge"
            style={{ color, borderColor: `${color}33` }}
          >
            {ACTION_LABELS[item.action] ?? item.action}
          </span>
          <span className="hq-target">{item.target}</span>
          <span className="hq-id">
            triggered by{" "}
            <span className="hq-uuid">
              {String(item.triggered_by).slice(0, 10)}…
            </span>
          </span>
          <button
            className="hq-btn-why"
            title="Ask AEGIS-AI to explain this decision"
            onClick={() => {
              setAlertContext({ latestRiskScore: item.risk_score, latestAction: item.action });
              sendPrompt(`Why should this alert trigger ${item.action}? The risk score is ${Math.round(item.risk_score * 100)}/100. Target: ${item.target}. Explain the RL agent decision briefly.`);
            }}
          >
            ⬡ Why?
          </button>
          <button
            className="hq-btn-why hq-btn-steps"
            title="Ask AEGIS-AI for next steps"
            onClick={() => {
              setAlertContext({ latestRiskScore: item.risk_score, latestAction: item.action });
              sendPrompt(`The autonomous engine wants to ${item.action} on ${item.target} (risk score: ${Math.round(item.risk_score * 100)}/100). Suggest 3 remediation steps for this incident.`);
            }}
          >
            ⬡ Next Steps
          </button>
        </div>

        <div className="hq-row-right">
          <RiskBar score={item.risk_score} />

          <span
            className={`hq-countdown ${expiring ? "hq-countdown-warn" : ""}`}
          >
            ⏱ {countdown}
          </span>

          {status === "pending" && (
            <div className="hq-actions">
              <button
                className="hq-btn-expand"
                onClick={() => setExpanded((p) => !p)}
                title="Add note / reason"
                disabled={item.busy}
              >
                {expanded ? "▲" : "▼"}
              </button>
              <button
                className="hq-btn-approve"
                onClick={handleApprove}
                disabled={item.busy}
              >
                {item.busy ? "…" : "✓ Approve"}
              </button>
              <button
                className="hq-btn-deny"
                onClick={handleDeny}
                disabled={item.busy}
              >
                {item.busy ? "…" : "✕ Deny"}
              </button>
            </div>
          )}

          {status === "executing" && (
            <span className="hq-status-badge hq-status-exec">● Executing</span>
          )}
          {status === "cancelled" && (
            <span className="hq-status-badge hq-status-cancel">
              ✕ Cancelled
            </span>
          )}
        </div>
      </div>

      {err && <div className="hq-row-error">⚠ {err}</div>}

      {expanded && status === "pending" && (
        <div className="hq-expand">
          <div className="hq-field">
            <label>
              Approve note <span className="hq-optional">(optional)</span>
            </label>
            <input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="e.g. Confirmed C2 beacon from threat intel…"
            />
          </div>
          <div className="hq-field">
            <label>
              Deny reason{" "}
              <span className="hq-required">* required to deny</span>
            </label>
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. False positive — internal scanner…"
            />
          </div>
        </div>
      )}
    </div>
  );
}

/* ── Main page ── */
export function HitlPage() {
  const [items, setItems] = useState<LocalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [fetchErr, setFetchErr] = useState<string | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const wsRef   = useRef<WebSocket | null>(null);

  const load = useCallback(async () => {
    if (IS_MOCK_AUTH) {
      setItems((prev) => (prev.length ? prev : mockHitlItems()));
      setLoading(false);
      return;
    }
    try {
      const res = await getHitlQueue();
      // Preserve local status overrides (executing/cancelled) from this session
      setItems((prev) => {
        const localMap = new Map(
          prev.map((p) => [String(p.id), p.localStatus]),
        );
        return res.data.map((item) => ({
          ...item,
          localStatus: localMap.get(String(item.id)),
        }));
      });
      setFetchErr(null);
    } catch (err) {
      setFetchErr(err instanceof Error ? err.message : "Failed to load queue");
    } finally {
      setLoading(false);
    }
  }, []);

  // ── Polling (10s fallback) ────────────────────────────────────
  useEffect(() => {
    load();
    pollRef.current = setInterval(load, 10_000);
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [load]);

  // ── FIX 4: WebSocket — instant refresh on hitl_required event ──
  // Connects to the same /v1/ws/alerts socket the rest of the app uses.
  // When the decision engine queues a new HITL action it broadcasts
  // { event: "hitl_required", ... } — we catch that and call load()
  // immediately instead of waiting for the next 10-second poll tick.
  // Polling stays in place as a fallback (network blip, missed frame).
  useEffect(() => {
    if (IS_MOCK_AUTH) return;

    import("../api/apiClient").then(({ BASE_WS, getToken }) => {
      const token = getToken();
      if (!token) return;

      try {
        const ws = new WebSocket(
          `${BASE_WS}/ws/alerts?token=${encodeURIComponent(token)}`,
        );

        ws.onmessage = (e: MessageEvent) => {
          try {
            const msg = JSON.parse(e.data as string);
            // Only react to hitl_required events — ignore alert frames and
            // auto_response frames so we don't trigger unnecessary fetches.
            if (msg?.event === "hitl_required") {
              load();
            }
          } catch {
            /* ignore malformed frames */
          }
        };

        // Silent error / close — polling handles continuity
        ws.onerror = () => {};
        ws.onclose = () => {};

        wsRef.current = ws;
      } catch {
        /* token missing or WebSocket unavailable — polling still works */
      }
    });

    return () => {
      wsRef.current?.close();
      wsRef.current = null;
    };
  }, [load]);

  function setBusy(id: string, busy: boolean) {
    setItems((prev) =>
      prev.map((i) => (String(i.id) === id ? { ...i, busy } : i)),
    );
  }

  async function handleApprove(id: string, note: string) {
    if (IS_MOCK_AUTH) {
      setItems((prev) =>
        prev.map((i) =>
          String(i.id) === id ? { ...i, localStatus: "executing" } : i,
        ),
      );
      return;
    }
    setBusy(id, true);
    try {
      await approveHitlAction(id, { note: note || undefined });
      setItems((prev) =>
        prev.map((i) =>
          String(i.id) === id
            ? { ...i, localStatus: "executing", busy: false }
            : i,
        ),
      );
    } finally {
      setBusy(id, false);
    }
  }

  async function handleDeny(id: string, reason: string) {
    if (IS_MOCK_AUTH) {
      setItems((prev) =>
        prev.map((i) =>
          String(i.id) === id ? { ...i, localStatus: "cancelled" } : i,
        ),
      );
      return;
    }
    setBusy(id, true);
    try {
      await denyHitlAction(id, { reason });
      setItems((prev) =>
        prev.map((i) =>
          String(i.id) === id
            ? { ...i, localStatus: "cancelled", busy: false }
            : i,
        ),
      );
    } finally {
      setBusy(id, false);
    }
  }

  const pending = items.filter(
    (i) => (i.localStatus ?? i.status) === "pending",
  );
  const completed = items.filter(
    (i) => (i.localStatus ?? i.status) !== "pending",
  );

  return (
    <>
      <style>{CSS}</style>
      <div className="hq-root">
        {/* header */}
        <div className="hq-header">
          <div className="hq-header-left">
            <h1 className="hq-title">HITL Queue</h1>
            <p className="hq-sub">
              Human-in-the-loop · autonomous action approvals
            </p>
          </div>
          <div className="hq-header-right">
            {pending.length > 0 && (
              <span className="hq-pending-badge">
                <span className="hq-pending-pulse" />
                {pending.length} pending
              </span>
            )}
            <span className="hq-poll-badge">live · polling every 10s</span>
          </div>
        </div>

        {/* explainer */}
        <div className="hq-explainer">
          <span className="hq-exp-icon">ℹ</span>
          <span>
            The autonomous decision engine queues high-risk actions here before
            executing. Approve to execute immediately, or deny with a reason —
            both are logged to the audit trail. Actions auto-expire after{" "}
            <strong>30 minutes</strong>.
          </span>
        </div>

        {/* fetch error */}
        {fetchErr && <div className="hq-fetch-error">⚠ {fetchErr}</div>}

        {/* loading */}
        {loading && (
          <div className="hq-state">
            <span className="hq-spinner" />
            Loading queue…
          </div>
        )}

        {/* empty */}
        {!loading && items.length === 0 && (
          <div className="hq-state hq-empty">
            <svg
              width="32"
              height="32"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--border-subtle)"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <polyline points="9 11 12 14 22 4" />
              <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" />
            </svg>
            Queue is clear — no pending actions
          </div>
        )}

        {pending.length > 0 && (
          <div className="hq-section">
            <p className="hq-section-label">Pending approval</p>
            <div className="hq-list">
              {pending.map((item) => (
                <HitlRow
                  key={item.id}
                  item={item}
                  onApprove={handleApprove}
                  onDeny={handleDeny}
                />
              ))}
            </div>
          </div>
        )}

        {completed.length > 0 && (
          <div className="hq-section">
            <p className="hq-section-label">Completed this session</p>
            <div className="hq-list">
              {completed.map((item) => (
                <HitlRow
                  key={item.id}
                  item={item}
                  onApprove={handleApprove}
                  onDeny={handleDeny}
                />
              ))}
            </div>
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
.hq-root {
  padding: clamp(20px, 2vw, 32px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 20px;
  box-sizing: border-box;
}
.hq-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 12px;
}
.hq-header-left { display: flex; flex-direction: column; gap: 4px; }
.hq-title {
  font-family: var(--font-sans);
  font-size: clamp(22px, 2vw, 30px); font-weight: 700;
  color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.hq-sub {
  font-family: var(--font-mono);
  font-size: 14px; letter-spacing: 0.06em;
  text-transform: uppercase; color: var(--text-soft); margin: 0;
}
.hq-header-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.hq-pending-badge {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--danger); border: 1px solid rgba(224,60,82,0.25);
  background: rgba(224,60,82,0.06); padding: 4px 10px; border-radius: 2px;
}
.hq-pending-pulse {
  width: 6px; height: 6px; border-radius: 50%; background: var(--danger);
  animation: hqPulse 1s ease-in-out infinite; flex-shrink: 0;
}
@keyframes hqPulse { 0%,100%{opacity:1}50%{opacity:0.3} }
.hq-poll-badge {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase;
  color: var(--text-soft); border: 1px solid var(--border-subtle);
  padding: 4px 10px; border-radius: 2px;
}
.hq-explainer {
  display: flex; align-items: flex-start; gap: 10px;
  background: rgba(0,212,232,0.03); border: 1px solid rgba(0,212,232,0.1);
  border-radius: 2px; padding: 12px 16px;
  font-family: var(--font-mono); font-size: 14px;
  line-height: 1.7; color: var(--text-muted); letter-spacing: 0.02em;
}
.hq-exp-icon { color: var(--accent); font-size: 14px; flex-shrink: 0; margin-top: 1px; }
.hq-explainer strong { color: var(--text-head); font-weight: 700; }
.hq-fetch-error {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--danger); background: rgba(224,60,82,0.06);
  border: 1px solid rgba(224,60,82,0.2); border-radius: 2px;
  padding: 9px 14px; letter-spacing: 0.04em;
}
.hq-state {
  display: flex; align-items: center; gap: 12px;
  padding: 40px 20px; justify-content: center;
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft);
  letter-spacing: 0.05em;
}
.hq-empty { flex-direction: column; gap: 16px; }
.hq-spinner {
  width: 14px; height: 14px; border: 2px solid var(--border-subtle);
  border-top-color: var(--accent); border-radius: 50%;
  animation: hqSpin 0.8s linear infinite; flex-shrink: 0;
}
@keyframes hqSpin { to{transform:rotate(360deg)} }
.hq-section { display: flex; flex-direction: column; gap: 10px; }
.hq-section-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-soft);
}
.hq-list { display: flex; flex-direction: column; gap: 8px; }
.hq-row {
  background: var(--bg-surface); border: 1px solid var(--border-subtle);
  border-left: 3px solid transparent; border-radius: 2px;
  padding: 16px 18px; display: flex; flex-direction: column; gap: 12px;
  transition: background 0.15s;
  animation: hqSlide 0.2s ease both;
}
@keyframes hqSlide { from{opacity:0;transform:translateY(-4px)} to{opacity:1;transform:translateY(0)} }
.hq-row:hover { background: var(--bg-raised); }
.hq-row-done { opacity: 0.5; }
.hq-row-main {
  display: flex; align-items: center;
  justify-content: space-between; gap: 16px; flex-wrap: wrap;
}
.hq-row-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.hq-action-badge {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
  padding: 3px 9px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.hq-target { font-family: var(--font-mono); font-size: 14px; color: var(--text-head); font-weight: 700; }
.hq-id { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); }
.hq-uuid { color: var(--text-muted); }
.hq-row-right { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
.hq-risk-wrap { display: flex; align-items: center; gap: 8px; min-width: 120px; }
.hq-risk-val { font-family: var(--font-sans); font-size: 18px; font-weight: 700; min-width: 28px; text-align: right; flex-shrink: 0; }
.hq-risk-track { flex: 1; height: 4px; background: var(--border-subtle); border-radius: 2px; overflow: hidden; }
.hq-risk-fill { height: 100%; border-radius: 2px; transition: width 0.6s ease; }
.hq-countdown { font-family: var(--font-mono); font-size: 14px; color: var(--text-muted); letter-spacing: 0.05em; white-space: nowrap; }
.hq-countdown-warn { color: var(--danger); animation: hqPulse 1s ease-in-out infinite; }
.hq-actions { display: flex; align-items: center; gap: 6px; }
.hq-btn-expand { background: none; border: 1px solid var(--border-subtle); border-radius: 2px; padding: 5px 8px; font-size: 14px; color: var(--text-muted); cursor: pointer; transition: color 0.2s, border-color 0.2s; }
.hq-btn-expand:hover { color: var(--text-head); border-color: var(--text-soft); }
.hq-btn-expand:disabled, .hq-btn-approve:disabled, .hq-btn-deny:disabled { opacity: 0.4; cursor: not-allowed; }
.hq-btn-approve { background: rgba(0,212,232,0.08); border: 1px solid rgba(0,212,232,0.25); border-radius: 2px; padding: 6px 14px; font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.08em; color: var(--accent); cursor: pointer; transition: background 0.2s, box-shadow 0.2s; }
.hq-btn-approve:hover:not(:disabled) { background: rgba(0,212,232,0.14); box-shadow: 0 0 16px rgba(0,212,232,0.15); }
.hq-btn-deny { background: rgba(224,60,82,0.08); border: 1px solid rgba(224,60,82,0.25); border-radius: 2px; padding: 6px 14px; font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.08em; color: var(--danger); cursor: pointer; transition: background 0.2s, box-shadow 0.2s; }
.hq-btn-deny:hover:not(:disabled) { background: rgba(224,60,82,0.14); box-shadow: 0 0 16px rgba(224,60,82,0.15); }
.hq-status-badge { font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.08em; padding: 4px 10px; border-radius: 2px; border: 1px solid; }
.hq-status-exec   { color: var(--accent); border-color: rgba(0,212,232,0.25); background: rgba(0,212,232,0.06); }
.hq-status-cancel { color: var(--text-muted); border-color: var(--border-subtle); background: rgba(74,90,122,0.06); }
.hq-row-error { font-family: var(--font-mono); font-size: 14px; color: var(--danger); letter-spacing: 0.04em; }
.hq-expand { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; padding-top: 12px; border-top: 1px solid var(--border-subtle); }
.hq-field { display: flex; flex-direction: column; gap: 6px; }
.hq-field label { font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.15em; text-transform: uppercase; color: var(--text-muted); }
.hq-optional { color: var(--text-soft); }
.hq-required { color: var(--danger); }
.hq-field input { background: rgba(0,212,232,0.025); border: 1px solid var(--border-subtle); border-radius: 2px; padding: 9px 12px; font-family: var(--font-mono); font-size: 14px; color: var(--text-head); outline: none; transition: border-color 0.2s; caret-color: var(--accent); }
.hq-field input:focus { border-color: rgba(0,212,232,0.4); }
.hq-field input::placeholder { color: var(--text-soft); }
@media (max-width: 768px) {
  .hq-expand { grid-template-columns: 1fr; }
  .hq-row-main { flex-direction: column; align-items: flex-start; }
}

.hq-btn-why { background:rgba(0,212,232,0.05); border:1px solid rgba(0,212,232,0.2); border-radius:2px; padding:4px 10px; font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.08em; color:var(--accent); cursor:pointer; transition:background 0.2s,box-shadow 0.2s; white-space:nowrap; }
.hq-btn-why:hover { background:rgba(0,212,232,0.12); box-shadow:0 0 12px rgba(0,212,232,0.15); }
.hq-btn-steps { color:var(--info); border-color:rgba(59,130,196,0.2); background:rgba(59,130,196,0.05); }
.hq-btn-steps:hover { background:rgba(59,130,196,0.12); box-shadow:0 0 12px rgba(59,130,196,0.15); }
`;
