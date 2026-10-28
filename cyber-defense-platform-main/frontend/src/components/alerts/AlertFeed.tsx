// src/components/alerts/AlertFeed.tsx
import { useEffect, useRef, useState } from "react";
import type { Alert } from "../../types/alert";
import { getToken, BASE_WS } from "../../api/apiClient";
import { useAegisChat } from "../../context/AegisChatContext";

const SEV_CONFIG: Record<string, { label: string; color: string; bg: string }> =
  {
    critical: {
      label: "CRIT",
      color: "var(--danger)",
      bg: "rgba(224,60,82,0.08)",
    },
    high: { label: "HIGH", color: "var(--warn)", bg: "rgba(212,134,10,0.08)" },
    medium: { label: "MED", color: "var(--warn)", bg: "rgba(212,134,10,0.08)" },
    low: { label: "LOW", color: "var(--text-muted)", bg: "rgba(74,90,122,0.08)" },
  };

const TYPE_CONFIG: Record<string, { label: string; color: string }> = {
  dos: { label: "DoS", color: "var(--danger)" },
  bruteforce: { label: "Brute Force", color: "var(--warn)" },
  brute_force: { label: "Brute Force", color: "var(--warn)" },
  scan: { label: "Port Scan", color: "var(--info)" },
  port_scan: { label: "Port Scan", color: "var(--info)" },
  c2: { label: "C2", color: "var(--warn)" },
  malware: { label: "Malware", color: "var(--danger)" },
  insider: { label: "Insider", color: "var(--accent)" },
  honeypot: { label: "Honeypot", color: "var(--accent)" },
  anomaly: { label: "Anomaly", color: "var(--accent)" },
  hitl_pending: { label: "HITL", color: "var(--info)" },
};

const MAX_BUFFER = 200;

function fmtTime(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function buildAlertPrompt(alert: Alert): string {
  return `Explain this cybersecurity alert:

Type: ${alert.type}
Severity: ${alert.severity}
Source IP: ${alert.src_ip}
Destination: ${alert.dst_ip}
Confidence: ${Math.round((alert.confidence ?? 0) * 100)}%
MITRE Tactic: ${alert.mitre_tactic ?? "unknown"}
Rule triggered: ${alert.rule_triggered ?? "none"}
${alert.description ? `Description: ${alert.description}` : ""}`;
}

interface AlertFeedProps {
  externalAlerts?: Alert[];
}

export function AlertFeed({ externalAlerts }: AlertFeedProps) {
  const { sendPrompt, setAlertContext } = useAegisChat();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const pausedRef = useRef(false);
  const listRef = useRef<HTMLDivElement>(null);

  pausedRef.current = paused;

  useEffect(() => {
    if (!externalAlerts) return;
    setAlerts(externalAlerts.slice(-MAX_BUFFER));
  }, [externalAlerts]);

  useEffect(() => {
    if (externalAlerts !== undefined) return;
    const token = getToken() ?? "";
    const ws = new WebSocket(`${BASE_WS}/ws/alerts?token=${token}`);
    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onerror = () => setConnected(false);
    ws.onmessage = (e) => {
      if (pausedRef.current) return;
      try {
        const alert: Alert = JSON.parse(e.data as string);
        setAlerts((prev) => {
          const next = [alert, ...prev];
          return next.length > MAX_BUFFER ? next.slice(0, MAX_BUFFER) : next;
        });
      } catch {
        /* ignore */
      }
    };
    return () => ws.close();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!paused && listRef.current) listRef.current.scrollTop = 0;
  }, [alerts, paused]);

  function handleAlertClick(alert: Alert) {
    setSelected(String(alert.id));
    // Update live context in AEGIS-AI
    setAlertContext({ latestAlert: alert });
    // Auto-send analysis prompt
    sendPrompt(buildAlertPrompt(alert));
  }

  const displayAlerts = externalAlerts
    ? externalAlerts.slice(0, MAX_BUFFER)
    : alerts;

  return (
    <>
      <style>{CSS}</style>
      <div className="af-root">
        <div className="af-header">
          <div className="af-title-row">
            <span className="af-icon" aria-hidden="true">
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
                <path d="M13.73 21a2 2 0 0 1-3.46 0" />
              </svg>
            </span>
            <span className="af-label">Live Alert Feed</span>
            {externalAlerts === undefined && (
              <span
                className={`af-conn-badge ${connected ? "af-conn-on" : "af-conn-off"}`}
              >
                <span className="af-conn-dot" />
                {connected ? "Live" : "Reconnecting"}
              </span>
            )}
          </div>
          <div className="af-header-right">
            <span className="af-click-hint">↗ click alert to analyze</span>
            <span className="af-count">
              {displayAlerts.length} / {MAX_BUFFER}
            </span>
            <button
              className={`af-pause-btn ${paused ? "af-paused" : ""}`}
              onClick={() => setPaused((p) => !p)}
              title={paused ? "Resume feed" : "Pause feed"}
            >
              {paused ? (
                <svg
                  width="10"
                  height="10"
                  viewBox="0 0 24 24"
                  fill="currentColor"
                >
                  <polygon points="5 3 19 12 5 21 5 3" />
                </svg>
              ) : (
                <svg
                  width="10"
                  height="10"
                  viewBox="0 0 24 24"
                  fill="currentColor"
                >
                  <rect x="6" y="4" width="4" height="16" rx="1" />
                  <rect x="14" y="4" width="4" height="16" rx="1" />
                </svg>
              )}
              {paused ? "Resume" : "Pause"}
            </button>
          </div>
        </div>

        <div className="af-list" ref={listRef}>
          {displayAlerts.length === 0 ? (
            <div className="af-empty">
              <span className="af-empty-spinner" />
              Waiting for alerts…
            </div>
          ) : (
            displayAlerts.map((alert) => {
              const sev = SEV_CONFIG[alert.severity] ?? SEV_CONFIG.low;
              const typ = TYPE_CONFIG[alert.type] ?? {
                label: alert.type,
                color: "var(--text-muted)",
              };
              const isInsider = alert.type === "insider";
              const isSelected = alert.id === selected;
              return (
                <div
                  key={alert.id}
                  className={`af-row ${isInsider ? "af-row-insider" : ""} ${isSelected ? "af-row-selected" : ""}`}
                  style={{ borderLeftColor: sev.color }}
                  onClick={() => handleAlertClick(alert)}
                  title="Click to analyze in AEGIS-AI"
                >
                  <span
                    className="af-sev"
                    style={{ color: sev.color, background: sev.bg }}
                  >
                    {sev.label}
                  </span>
                  <span
                    className="af-type"
                    style={{ color: typ.color, borderColor: `${typ.color}33` }}
                  >
                    {isInsider && <span className="af-insider-icon">⚑ </span>}
                    {typ.label}
                  </span>
                  <div className="af-ips">
                    <span className="af-ip af-src">{alert.src_ip}</span>
                    <span className="af-arrow">→</span>
                    <span className="af-ip af-dst">{alert.dst_ip}</span>
                  </div>
                  {alert.mitre_tactic && (
                    <span className="af-mitre">{alert.mitre_tactic}</span>
                  )}
                  <span className="af-conf">
                    {Math.round((alert.confidence ?? 0) * 100)}%
                  </span>
                  <span className="af-time">{fmtTime(alert.timestamp)}</span>
                  <span className="af-analyze-icon" title="Analyze in AEGIS-AI">
                    ⬡
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </>
  );
}

const CSS = `
.af-root { background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; font-family:var(--font-mono); display:flex; flex-direction:column; overflow:hidden; }
.af-header { display:flex; align-items:center; justify-content:space-between; padding:14px 16px 13px; border-bottom:1px solid var(--border-subtle); flex-shrink:0; }
.af-title-row { display:flex; align-items:center; gap:7px; }
.af-icon { display:flex; align-items:center; }
.af-label { font-size:0.6875rem; letter-spacing:0.18em; text-transform:uppercase; color:var(--text-muted); }
.af-conn-badge { display:flex; align-items:center; gap:4px; font-size:0.6875rem; letter-spacing:0.1em; text-transform:uppercase; padding:2px 7px; border-radius:2px; border:1px solid; }
.af-conn-on  { color:var(--accent); border-color:rgba(0,212,232,0.2); background:rgba(0,212,232,0.04); }
.af-conn-off { color:var(--warn); border-color:rgba(212,134,10,0.2); background:rgba(212,134,10,0.04); }
.af-conn-dot { width:5px; height:5px; border-radius:50%; background:currentColor; flex-shrink:0; }
.af-conn-on .af-conn-dot { animation:afPulse 1.4s ease-in-out infinite; }
@keyframes afPulse { 0%,100%{opacity:1}50%{opacity:0.3} }
.af-header-right { display:flex; align-items:center; gap:10px; }
.af-click-hint { font-size:0.6875rem; letter-spacing:0.08em; color:var(--text-soft); font-style:italic; }
.af-count { font-size:0.6875rem; letter-spacing:0.08em; color:var(--text-soft); }
.af-pause-btn { display:flex; align-items:center; gap:5px; background:none; border:1px solid var(--border-subtle); border-radius:2px; padding:4px 9px; font-family:var(--font-mono); font-size:0.6875rem; letter-spacing:0.1em; text-transform:uppercase; color:var(--text-muted); cursor:pointer; transition:color 0.2s,border-color 0.2s; }
.af-pause-btn:hover { color:var(--accent); border-color:rgba(0,212,232,0.3); }
.af-pause-btn.af-paused { color:var(--warn); border-color:rgba(212,134,10,0.3); }
.af-list { flex:1; overflow-y:auto; max-height:480px; scrollbar-width:thin; scrollbar-color:var(--border-subtle) transparent; }
.af-list::-webkit-scrollbar { width:4px; }
.af-list::-webkit-scrollbar-thumb { background:var(--border-subtle); border-radius:2px; }
.af-empty { display:flex; align-items:center; gap:10px; padding:32px 20px; font-size:0.6875rem; color:var(--text-soft); letter-spacing:0.05em; }
.af-empty-spinner { width:12px; height:12px; border:2px solid var(--border-subtle); border-top-color:var(--accent); border-radius:50%; animation:afSpin 0.8s linear infinite; flex-shrink:0; }
@keyframes afSpin { to{transform:rotate(360deg)} }

.af-row {
  display:flex; align-items:center; gap:8px;
  padding:8px 14px 8px 12px;
  border-bottom:1px solid rgba(30,42,69,0.5);
  border-left:2px solid transparent;
  transition:background 0.15s, box-shadow 0.15s;
  flex-wrap:wrap;
  animation:afSlideIn 0.2s ease both;
  cursor:pointer;
  position:relative;
}
@keyframes afSlideIn { from{opacity:0;transform:translateY(-4px)} to{opacity:1;transform:translateY(0)} }
.af-row:hover { background:rgba(0,212,232,0.04); }
.af-row:hover .af-analyze-icon { opacity:1; }
.af-row-selected { background:rgba(0,212,232,0.08) !important; box-shadow:inset 0 0 0 1px rgba(0,212,232,0.2); }
.af-row-insider { background:rgba(6,182,212,0.04); }
.af-row-insider:hover { background:rgba(6,182,212,0.07); }

.af-sev { font-size:0.6875rem; font-weight:700; letter-spacing:0.1em; padding:2px 6px; border-radius:2px; flex-shrink:0; }
.af-type { font-size:0.6875rem; letter-spacing:0.08em; text-transform:uppercase; padding:2px 6px; border-radius:2px; border:1px solid; flex-shrink:0; display:flex; align-items:center; gap:2px; }
.af-insider-icon { font-style:normal; font-size:0.6875rem; }
.af-ips { display:flex; align-items:center; gap:4px; flex:1; min-width:0; }
.af-ip { font-size:0.6875rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.af-src { color:var(--danger); } .af-dst { color:var(--text-head); }
.af-arrow { color:var(--border-subtle); font-size:0.6875rem; flex-shrink:0; }
.af-mitre { font-size:0.6875rem; color:var(--info); letter-spacing:0.05em; flex-shrink:0; border:1px solid rgba(59,130,196,0.2); padding:1px 5px; border-radius:2px; }
.af-conf { font-size:0.6875rem; color:var(--text-soft); flex-shrink:0; min-width:30px; text-align:right; }
.af-time { font-size:0.6875rem; color:var(--text-soft); flex-shrink:0; min-width:72px; text-align:right; }
.af-analyze-icon { font-size:11px; color:var(--accent); opacity:0; transition:opacity 0.15s; flex-shrink:0; }
`;
