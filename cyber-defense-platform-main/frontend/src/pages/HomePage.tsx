// src/pages/HomePage.tsx
// AEGIS-AI — Mission Control Dashboard

import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { getModelStats } from "../api/modelApi";
import { BASE_URL, authHeaders } from "../api/apiClient";

interface Stats {
  accuracy: number;
  alerts_today: number;
  incidents_open: number;
  model_version: string;
  training_active: boolean;
}

interface RecentEvent {
  id: string;
  time: string;
  type: "alert" | "incident" | "action" | "model";
  severity?: "critical" | "high" | "medium" | "low";
  message: string;
}

function Counter({
  to,
  decimals = 0,
  suffix = "",
}: {
  to: number;
  decimals?: number;
  suffix?: string;
}) {
  const [val, setVal] = useState(0);
  useEffect(() => {
    let start = 0;
    const steps = 40;
    const inc = to / steps;
    const t = setInterval(() => {
      start += inc;
      if (start >= to) {
        setVal(to);
        clearInterval(t);
      } else setVal(start);
    }, 28);
    return () => clearInterval(t);
  }, [to]);
  return (
    <>
      {val.toFixed(decimals)}
      {suffix}
    </>
  );
}

function ScanCanvas() {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = ref.current;
    if (!c) return;
    const ctx = c.getContext("2d")!;
    let raf: number;
    let offset = 0;
    const draw = () => {
      c.width = c.offsetWidth;
      c.height = c.offsetHeight;
      ctx.clearRect(0, 0, c.width, c.height);
      ctx.strokeStyle = "rgba(0,212,232,0.03)";
      ctx.lineWidth = 1;
      const gs = 52;
      for (let x = 0; x < c.width; x += gs) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, c.height);
        ctx.stroke();
      }
      for (let y = 0; y < c.height; y += gs) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(c.width, y);
        ctx.stroke();
      }
      const grad = ctx.createLinearGradient(0, offset - 80, 0, offset + 80);
      grad.addColorStop(0, "rgba(0,212,232,0)");
      grad.addColorStop(0.5, "rgba(0,212,232,0.04)");
      grad.addColorStop(1, "rgba(0,212,232,0)");
      ctx.fillStyle = grad;
      ctx.fillRect(0, offset - 80, c.width, 160);
      offset = (offset + 0.6) % c.height;
      raf = requestAnimationFrame(draw);
    };
    draw();
    return () => cancelAnimationFrame(raf);
  }, []);
  return <canvas ref={ref} className="hp-canvas" />;
}

const MOCK_EVENTS: RecentEvent[] = [
  {
    id: "1",
    time: "2m ago",
    type: "alert",
    severity: "critical",
    message: "Malware beacon detected — 192.168.1.45 → 10.0.0.12",
  },
  {
    id: "2",
    time: "5m ago",
    type: "action",
    message: "HITL approved: block_ip on 10.0.0.99 (risk 78/100)",
  },
  {
    id: "3",
    time: "11m ago",
    type: "alert",
    severity: "high",
    message: "SSH brute-force from 10.0.0.99 — 47 attempts",
  },
  {
    id: "4",
    time: "18m ago",
    type: "incident",
    message: "Incident opened: BRUTE_FORCE campaign escalated",
  },
  {
    id: "5",
    time: "34m ago",
    type: "model",
    message: "XGBoost retrained — accuracy updated from 91.4% → 92.1%",
  },
  {
    id: "6",
    time: "1h ago",
    type: "alert",
    severity: "medium",
    message: "Port scan sweep from 172.16.0.55 — 3 hosts probed",
  },
];

async function fetchStats(): Promise<Stats> {
  const [model, incRes] = await Promise.all([
    getModelStats(),
    fetch(`${BASE_URL}/incidents?limit=1`, { headers: authHeaders() })
      .then((r) => r.json())
      .catch(() => ({ total: 0 })),
  ]);
  return {
    accuracy: model.accuracy ?? 0,
    alerts_today: model.alerts_today ?? 0,
    incidents_open: incRes.total ?? 0,
    model_version: model.model_version ?? "v1.0",
    training_active: model.training_active ?? false,
  };
}

const SEV_COLOR: Record<string, string> = {
  critical: "var(--danger)",
  high: "var(--warn)",
  medium: "#9b7a1a",
  low: "var(--text-muted)",
};

const EVENT_ICON: Record<RecentEvent["type"], string> = {
  alert: "⚠",
  incident: "◈",
  action: "✓",
  model: "⬡",
};

const TICKER_MSGS = [
  "Scanning network — 0 anomalies detected",
  "XGBoost classifier active — 92.1% accuracy",
  "Suricata IDS monitoring all interfaces",
  "RL agent watching — no autonomous actions pending",
  "Wazuh SIEM: log ingestion nominal",
  "Threat intel feed updated 3 minutes ago",
  "Isolation Forest baseline: stable",
];

function useTicker() {
  const [idx, setIdx] = useState(0);
  useEffect(() => {
    const t = setInterval(
      () => setIdx((i) => (i + 1) % TICKER_MSGS.length),
      3500,
    );
    return () => clearInterval(t);
  }, []);
  return TICKER_MSGS[idx];
}

export function HomePage() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<Stats | null>(null);
  const [ready, setReady] = useState(false);
  const tickerMsg = useTicker();

  useEffect(() => {
    if (IS_MOCK_AUTH) {
      setStats({
        accuracy: 0.921,
        alerts_today: 47,
        incidents_open: 3,
        model_version: "xgb-v2.4",
        training_active: false,
      });
      setTimeout(() => setReady(true), 100);
      return;
    }
    fetchStats()
      .then((s) => {
        setStats(s);
        setReady(true);
      })
      .catch(() => setReady(true));
    const t = setInterval(
      () =>
        fetchStats()
          .then(setStats)
          .catch(() => {}),
      30_000,
    );
    return () => clearInterval(t);
  }, []);

  const QUICK_LINKS = [
    {
      label: "Live Alerts",
      path: "/alerts",
      accent: "var(--danger)",
      desc: "Real-time detection feed",
      count: stats?.alerts_today,
      icon: "⚡",
      meta: `${stats?.alerts_today ?? 0} alerts today`,
    },
    {
      label: "Incidents",
      path: "/incidents",
      accent: "var(--warn)",
      desc: "Correlated incident records",
      count: stats?.incidents_open,
      icon: "◈",
      meta: `${stats?.incidents_open ?? 0} open`,
    },
    {
      label: "HITL Queue",
      path: "/hitl",
      accent: "var(--accent)",
      desc: "Approve autonomous actions",
      count: null,
      icon: "⬡",
      meta: "Awaiting review",
    },
    {
      label: "Threat Intel",
      path: "/threat-intel",
      accent: "var(--info)",
      desc: "IOC enrichment · VirusTotal",
      count: null,
      icon: "◎",
      meta: "VT · AbuseIPDB · Shodan",
    },
    {
      label: "Control Panel",
      path: "/control",
      accent: "var(--text-muted)",
      desc: "Rules · AI training config",
      count: null,
      icon: "⊞",
      meta: `RL ${stats?.training_active ? "training" : "monitoring"}`,
    },
    {
      label: "Forensics",
      path: "/forensics",
      accent: "var(--safe)",
      desc: "Attack chain & evidence export",
      count: null,
      icon: "⊕",
      meta: "PCAP · JSON · PDF export",
    },
  ];

  return (
    <>
      <style>{CSS}</style>
      <div className={`hp-root ${ready ? "hp-ready" : ""}`}>
        <ScanCanvas />

        {/* ── Top: hero + stats side by side ── */}
        <div className="hp-top">
          <div className="hp-hero">
            <div className="hp-badge">AUTONOMOUS AI CYBER DEFENSE · ACTIVE</div>
            <h1 className="hp-title">
              <span className="hp-title-aegis">
                <span className="hp-glitch" data-text="AEGIS">
                  AEGIS
                </span>
              </span>
              <span className="hp-title-dash"> — </span>
              <span className="hp-title-ai">
                <span className="hp-glow-pulse">AI</span>
              </span>
            </h1>
            <p className="hp-subtitle">
              Self-learning security · ML threat detection · RL autonomous
              response · HITL control
            </p>
            <button className="hp-cta" onClick={() => navigate("/alerts")}>
              <span>▶</span> ENTER MISSION CONTROL
            </button>
            <div className="hp-threat-ticker">
              <span className="hp-ticker-dot" />
              <span className="hp-ticker-text">{tickerMsg}</span>
            </div>
          </div>

          {/* ── Stats column ── */}
          <div className="hp-stats-col">
            <div className="hp-stat-row">
              <div className="hp-stat">
                <span className="hp-stat-val">
                  {stats ? (
                    <Counter
                      to={stats.accuracy * 100}
                      decimals={1}
                      suffix="%"
                    />
                  ) : (
                    "—"
                  )}
                </span>
                <span className="hp-stat-label">Detection Confidence</span>
              </div>
              <div className="hp-stat">
                <span
                  className="hp-stat-val"
                  style={{
                    color:
                      stats && stats.alerts_today > 0
                        ? "var(--danger)"
                        : "var(--safe)",
                  }}
                >
                  {stats != null ? <Counter to={stats.alerts_today} /> : "—"}
                </span>
                <span className="hp-stat-label">Active Alerts</span>
              </div>
            </div>
            <div className="hp-stat-row">
              <div className="hp-stat">
                <span
                  className="hp-stat-val"
                  style={{
                    color:
                      stats && stats.incidents_open > 0
                        ? "var(--warn)"
                        : "var(--safe)",
                  }}
                >
                  {stats != null ? <Counter to={stats.incidents_open} /> : "—"}
                </span>
                <span className="hp-stat-label">Open Incidents</span>
              </div>
              <div className="hp-stat">
                <span
                  className="hp-stat-val"
                  style={{ color: "var(--safe)", fontSize: "14px" }}
                >
                  {stats?.model_version ?? "—"}
                </span>
                <span className="hp-stat-label">Model Version</span>
              </div>
            </div>
            <div className="hp-stat-row">
              <div className="hp-stat hp-stat-full">
                <span
                  className="hp-stat-val"
                  style={{
                    color: stats?.training_active
                      ? "var(--accent)"
                      : "var(--text-muted)",
                    fontSize: "13px",
                    letterSpacing: "0.08em",
                  }}
                >
                  {stats
                    ? stats.training_active
                      ? "● TRAINING ACTIVE"
                      : "◉ MONITORING"
                    : "—"}
                </span>
                <span className="hp-stat-label">RL Agent Status</span>
              </div>
            </div>
          </div>
        </div>

        {/* ── Bottom: cards + activity feed ── */}
        <div className="hp-bottom">
          <div className="hp-grid">
            {QUICK_LINKS.map((l, i) => (
              <button
                key={l.path}
                className="hp-card"
                style={
                  {
                    "--card-accent": l.accent,
                    animationDelay: `${i * 0.06}s`,
                  } as React.CSSProperties
                }
                onClick={() => navigate(l.path)}
              >
                <div className="hp-card-header">
                  <span className="hp-card-icon" style={{ color: l.accent }}>
                    {l.icon}
                  </span>
                  {l.count != null && l.count > 0 && (
                    <span
                      className="hp-card-badge"
                      style={{ background: l.accent }}
                    >
                      {l.count}
                    </span>
                  )}
                </div>
                <span className="hp-card-label">{l.label}</span>
                <span className="hp-card-desc">{l.desc}</span>
                <span className="hp-card-meta" style={{ color: l.accent }}>
                  {l.meta}
                </span>
                <span className="hp-card-arrow" style={{ color: l.accent }}>
                  →
                </span>
              </button>
            ))}
          </div>

          {/* ── Recent Activity Feed ── */}
          <div className="hp-feed">
            <div className="hp-feed-header">
              <span className="hp-feed-title">Recent Activity</span>
              <span className="hp-feed-live">
                <span className="hp-live-dot" />
                Live
              </span>
            </div>
            <div className="hp-feed-list">
              {MOCK_EVENTS.map((e, i) => (
                <div
                  key={e.id}
                  className="hp-event"
                  style={{ animationDelay: `${0.3 + i * 0.05}s` }}
                >
                  <span
                    className="hp-event-icon"
                    style={{
                      color: e.severity
                        ? SEV_COLOR[e.severity]
                        : "var(--text-muted)",
                    }}
                  >
                    {EVENT_ICON[e.type]}
                  </span>
                  <span className="hp-event-msg">{e.message}</span>
                  <span className="hp-event-time">{e.time}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="hp-footer">
          <span>
            AEGIS-AI v1.0 · XGBoost + Isolation Forest + Q-Learning RL
          </span>
          <span className="hp-footer-dot">·</span>
          <span>farhaankhan.dev</span>
          <span className="hp-footer-dot">·</span>
          <span className="hp-footer-live">● SYSTEM NOMINAL</span>
        </div>
      </div>
    </>
  );
}

const CSS = `
.hp-root {
  position: relative; height: calc(100vh - 52px); background: var(--bg-base);
  display: flex; flex-direction: column; padding: 24px 28px 16px;
  overflow: hidden; opacity: 0; transition: opacity 0.35s ease; gap: 16px;
}
.hp-ready { opacity: 1; }
.hp-canvas { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; z-index: 0; }

/* ── Top row ── */
.hp-top {
  position: relative; z-index: 1;
  display: grid; grid-template-columns: 1fr 360px; gap: 24px; align-items: stretch;
  flex-shrink: 0;
}

/* ── Hero ── */
.hp-hero { display: flex; flex-direction: column; gap: 16px; }
.hp-badge {
  font-family: var(--font-mono); font-size: 11px; font-weight: 600;
  letter-spacing: 0.08em; color: var(--accent);
  border: 1px solid var(--accent-border); padding: 4px 14px;
  display: inline-flex; align-items: center; gap: 8px; width: fit-content;
  position: relative; animation: hp-fade-in 0.5s ease both;
}
.hp-badge::before {
  content: ''; position: absolute; left: -1px; top: -1px; bottom: -1px;
  width: 3px; background: var(--accent);
}
.hp-title {
  font-family: var(--font-mono); font-size: clamp(44px, 5.5vw, 80px);
  font-weight: 700; letter-spacing: 0.03em; line-height: 1; margin: 0;
  animation: hp-fade-up 0.6s ease both 0.1s;
}
.hp-title-aegis { color: var(--text-head); }
.hp-title-dash  { color: var(--border-strong); }
.hp-title-ai    { color: var(--accent); text-shadow: 0 0 28px rgba(0,212,232,0.4); }
.hp-subtitle {
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  letter-spacing: 0.04em; line-height: 1.7; max-width: 520px;
  animation: hp-fade-up 0.6s ease both 0.15s;
}
.hp-cta {
  font-family: var(--font-mono); font-size: 12px; font-weight: 600;
  letter-spacing: 0.1em; color: var(--bg-base); background: var(--accent);
  border: none; padding: 12px 32px; cursor: pointer;
  display: inline-flex; align-items: center; gap: 10px; width: fit-content;
  transition: box-shadow 0.2s, transform 0.15s;
  animation: hp-fade-up 0.6s ease both 0.2s;
  clip-path: polygon(0 0, calc(100% - 8px) 0, 100% 8px, 100% 100%, 8px 100%, 0 calc(100% - 8px));
}
.hp-cta:hover { box-shadow: 0 0 28px rgba(0,212,232,0.35); transform: translateY(-1px); }

/* ── Stats column ── */
.hp-stats-col {
  display: flex; flex-direction: column; gap: 1px;
  border: 1px solid var(--border-subtle); background: var(--border-subtle);
  animation: hp-fade-up 0.6s ease both 0.2s;
}
.hp-stat-row {
  display: grid; grid-template-columns: 1fr 1fr; gap: 1px; background: var(--border-subtle);
  flex: 1;
}
.hp-stat {
  background: var(--bg-surface); padding: 18px 20px;
  display: flex; flex-direction: column; justify-content: center; gap: 6px;
}
.hp-stat-full { grid-column: span 2; }
.hp-stat-val {
  font-family: var(--font-mono); font-size: 26px; font-weight: 600;
  color: var(--accent); line-height: 1;
}
.hp-stat-label {
  font-family: var(--font-mono); font-size: 11px; letter-spacing: 0.07em;
  text-transform: uppercase; color: var(--text-muted);
}

/* ── Bottom row ── */
.hp-bottom {
  position: relative; z-index: 1;
  display: grid; grid-template-columns: 1fr 320px; gap: 16px; align-items: stretch;
  flex: 1; min-height: 0;
}

/* ── Nav cards ── */
.hp-grid {
  display: grid; grid-template-columns: repeat(3, 1fr);
  grid-template-rows: repeat(2, minmax(0, 1fr));
  gap: 1px; background: var(--border-subtle);
  border: 1px solid var(--border-subtle);
  height: 100%;
}
.hp-card {
  background: var(--bg-surface); border: none; padding: 20px 22px;
  display: flex; flex-direction: column; gap: 0; justify-content: space-between;
  cursor: pointer; position: relative; overflow: hidden; text-align: left;
  transition: background 0.15s; animation: hp-fade-up 0.5s ease both;
}
.hp-card-header {
  display: flex; align-items: center; justify-content: space-between; margin-bottom: 2px;
}
.hp-card-icon {
  font-size: 24px; line-height: 1; opacity: 0.65;
  transition: opacity 0.15s, transform 0.15s;
}
.hp-card:hover .hp-card-icon { opacity: 1; transform: scale(1.08); }
.hp-card-meta {
  font-family: var(--font-mono); font-size: 11px; opacity: 0.7;
  letter-spacing: 0.04em; margin-top: auto;
}
.hp-card::before {
  content: ''; position: absolute; left: 0; top: 0; bottom: 0;
  width: 2px; background: var(--card-accent); opacity: 0; transition: opacity 0.15s;
}
.hp-card:hover { background: var(--bg-raised); }
.hp-card:hover::before { opacity: 1; }
.hp-card:hover .hp-card-arrow { opacity: 1; transform: translateX(2px); }
.hp-card-label {
  font-family: var(--font-mono); font-size: 13px; font-weight: 600;
  letter-spacing: 0.06em; color: var(--text-head); text-transform: uppercase;
}
.hp-card-badge {
  font-family: var(--font-mono); font-size: 12px; font-weight: 700;
  color: var(--bg-base); padding: 1px 7px; border-radius: 2px; flex-shrink: 0;
}
.hp-card-desc { font-family: var(--font-mono); font-size: 12px; color: var(--text-muted); line-height: 1.4; }
.hp-card-arrow {
  font-size: 13px; color: var(--card-accent);
  opacity: 0; transition: opacity 0.15s, transform 0.15s;
  margin-top: 4px;
}

/* ── Activity feed ── */
.hp-feed {
  border: 1px solid var(--border-subtle); background: var(--bg-surface);
  display: flex; flex-direction: column; overflow: hidden;
  height: 100%;
}
.hp-feed-list { display: flex; flex-direction: column; flex: 1; overflow-y: auto; }
.hp-feed-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 16px; border-bottom: 1px solid var(--border-subtle);
}
.hp-feed-title {
  font-family: var(--font-mono); font-size: 11px; font-weight: 600;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
}
.hp-feed-live {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 12px; color: var(--safe);
  letter-spacing: 0.06em;
}
.hp-live-dot {
  width: 5px; height: 5px; border-radius: 50%; background: var(--safe);
  animation: hp-pulse 1.8s ease-in-out infinite; flex-shrink: 0;
}

.hp-event {
  display: grid; grid-template-columns: 16px 1fr auto;
  align-items: start; gap: 8px;
  padding: 10px 14px; border-bottom: 1px solid var(--border-faint);
  animation: hp-fade-up 0.4s ease both;
  transition: background 0.12s;
}
.hp-event:hover { background: var(--bg-raised); }
.hp-event:last-child { border-bottom: none; }
.hp-event-icon { font-size: 12px; margin-top: 1px; flex-shrink: 0; }
.hp-event-msg {
  font-family: var(--font-mono); font-size: 11px; color: var(--text-body);
  line-height: 1.5;
}
.hp-event-time {
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  white-space: nowrap; margin-top: 1px; flex-shrink: 0;
}

/* ── Footer ── */
.hp-footer {
  position: relative; z-index: 1; display: flex; align-items: center; gap: 14px;
  font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); letter-spacing: 0.06em;
  flex-shrink: 0;
}
.hp-footer-dot  { color: var(--text-soft); }
.hp-footer-live { color: var(--safe); }


/* ── Threat ticker ── */
.hp-threat-ticker {
  display: flex; align-items: center; gap: 8px;
  font-family: var(--font-mono); font-size: 11px;
  color: var(--text-muted); letter-spacing: 0.05em;
  animation: hp-fade-up 0.6s ease both 0.4s;
}
.hp-ticker-dot {
  width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0;
  background: var(--safe); position: relative;
  animation: hp-ticker-pulse 2s ease-in-out infinite;
}
.hp-ticker-text {
  animation: hp-ticker-fade 0.5s ease;
}
@keyframes hp-ticker-fade {
  from { opacity: 0; transform: translateX(6px); }
  to   { opacity: 1; transform: translateX(0); }
}
.hp-ticker-dot::after {
  content: ''; position: absolute; inset: -4px; border-radius: 50%;
  border: 1px solid var(--safe); opacity: 0;
  animation: hp-ticker-ring 2s ease-in-out infinite;
}
@keyframes hp-ticker-pulse {
  0%,100% { opacity: 1; }
  50%     { opacity: 0.4; }
}
@keyframes hp-ticker-ring {
  0%   { transform: scale(0.6); opacity: 0.8; }
  100% { transform: scale(2.2); opacity: 0; }
}

/* ── Logo animations ── */
.hp-glitch {
  position: relative; display: inline-block;
  animation: hp-glitch-idle 6s ease-in-out infinite;
}
.hp-glitch::before,
.hp-glitch::after {
  content: attr(data-text);
  position: absolute; left: 0; top: 0;
  width: 100%; height: 100%;
  color: var(--text-head);
}
.hp-glitch::before {
  color: var(--danger); clip-path: polygon(0 20%, 100% 20%, 100% 40%, 0 40%);
  animation: hp-glitch-before 6s ease-in-out infinite;
  opacity: 0;
}
.hp-glitch::after {
  color: var(--accent); clip-path: polygon(0 55%, 100% 55%, 100% 75%, 0 75%);
  animation: hp-glitch-after 6s ease-in-out infinite;
  opacity: 0;
}
@keyframes hp-glitch-idle {
  0%,89%,100% { transform: translate(0); }
  90%    { transform: translate(-2px, 1px); }
  91%    { transform: translate(2px, -1px); }
  92%    { transform: translate(0); }
  93%    { transform: translate(-1px, 2px); }
  94%    { transform: translate(0); }
}
@keyframes hp-glitch-before {
  0%,89%,100% { opacity: 0; transform: translate(0); }
  90%    { opacity: 0.8; transform: translate(-4px, 0); }
  91%    { opacity: 0.6; transform: translate(3px, 0); }
  92%    { opacity: 0; }
}
@keyframes hp-glitch-after {
  0%,89%,100% { opacity: 0; transform: translate(0); }
  90%    { opacity: 0; }
  91%    { opacity: 0.7; transform: translate(4px, 0); }
  93%    { opacity: 0.5; transform: translate(-2px, 0); }
  94%    { opacity: 0; }
}

.hp-glow-pulse {
  display: inline-block;
  animation: hp-ai-glow 3s ease-in-out infinite;
}
@keyframes hp-ai-glow {
  0%,100% { text-shadow: 0 0 20px rgba(0,212,232,0.4), 0 0 40px rgba(0,212,232,0.1); }
  50%     { text-shadow: 0 0 40px rgba(0,212,232,0.8), 0 0 80px rgba(0,212,232,0.3), 0 0 120px rgba(0,212,232,0.1); }
}
@keyframes hp-fade-in { from { opacity: 0; } to { opacity: 1; } }
@keyframes hp-fade-up { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }
@keyframes hp-pulse   { 0%,100%{opacity:1} 50%{opacity:0.35} }

@media (max-width: 1200px) {
  .hp-top    { grid-template-columns: 1fr 300px; }
  .hp-bottom { grid-template-columns: 1fr 280px; }
}
@media (max-width: 1024px) {
  .hp-root   { height: auto; min-height: calc(100vh - 52px); overflow-y: auto; }
  .hp-top    { grid-template-columns: 1fr; }
  .hp-bottom { grid-template-columns: 1fr; }
  .hp-grid   { grid-template-rows: auto; height: auto; grid-template-columns: repeat(2, 1fr); }
  .hp-feed   { height: auto; max-height: 400px; }
}
@media (max-width: 600px) {
  .hp-root { padding: 16px 14px; gap: 12px; }
  .hp-grid { grid-template-columns: 1fr; }
  .hp-title { font-size: 36px; }
}
`;
