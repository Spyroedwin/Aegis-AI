// src/pages/ObservabilityPage.tsx
//
// Mock Grafana-style panels built with Recharts.
// When Grafana is live, replace each <MockPanel> with:
//   <iframe src="https://grafana.yourdomain.com/d/panel-uid?kiosk" ... />
//
import { useMemo } from "react";
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import { useModelStatus } from "../hooks/useModelStatus";

// ── Mock time-series generator ─────────────────────────────────────────────
function genSeries(
  points: number,
  base: number,
  variance: number,
  trend = 0,
): { time: string; value: number }[] {
  const now = Date.now();
  return Array.from({ length: points }, (_, i) => {
    const t = new Date(now - (points - i) * 5 * 60 * 1000);
    const v = Math.max(0, base + trend * i + (Math.random() - 0.5) * variance);
    return {
      time: t.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
      }),
      value: parseFloat(v.toFixed(2)),
    };
  });
}

// ── Shared tooltip ─────────────────────────────────────────────────────────
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function ChartTooltip({ active, payload, label, unit = "" }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
        borderRadius: 2,
        padding: "7px 11px",
        fontFamily: "var(--font-mono)",
        fontSize: 10,
      }}
    >
      <p style={{ color: "var(--text-muted)", marginBottom: 4, letterSpacing: "0.1em" }}>
        {label}
      </p>
      {payload.map((p: { dataKey: string; color: string; value: number }) => (
        <div key={p.dataKey} style={{ color: p.color, fontWeight: 700 }}>
          {p.value}
          {unit}
        </div>
      ))}
    </div>
  );
}

// ── Stat card ──────────────────────────────────────────────────────────────
function StatCard({
  label,
  value,
  unit = "",
  color,
  sub,
}: {
  label: string;
  value: string | number;
  unit?: string;
  color: string;
  sub?: string;
}) {
  return (
    <div className="ob-stat">
      <span className="ob-stat-label">{label}</span>
      <span className="ob-stat-val" style={{ color }}>
        {value}
        <span className="ob-stat-unit">{unit}</span>
      </span>
      {sub && <span className="ob-stat-sub">{sub}</span>}
    </div>
  );
}

// ── Panel wrapper ──────────────────────────────────────────────────────────
function Panel({
  title,
  icon,
  color,
  status,
  children,
}: {
  title: string;
  icon: React.ReactNode;
  color: string;
  status?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="ob-panel">
      <div
        className="ob-panel-header"
        style={{ borderBottomColor: `${color}30` }}
      >
        <span style={{ color, display: "flex", alignItems: "center" }}>
          {icon}
        </span>
        <span className="ob-panel-title">{title}</span>
        {status && (
          <span
            className="ob-panel-status"
            style={{
              color,
              borderColor: `${color}33`,
              background: `${color}0d`,
            }}
          >
            <span className="ob-panel-dot" style={{ background: color }} />
            {status}
          </span>
        )}
        <span className="ob-panel-badge">Grafana</span>
      </div>
      {children}
    </div>
  );
}

// ── Health indicator row ───────────────────────────────────────────────────
function HealthRow({
  label,
  status,
  latency,
}: {
  label: string;
  status: "up" | "degraded" | "down";
  latency?: string;
}) {
  const cfg = {
    up: { color: "var(--accent)", label: "UP" },
    degraded: { color: "var(--warn)", label: "DEGRADED" },
    down: { color: "var(--danger)", label: "DOWN" },
  }[status];
  return (
    <div className="ob-health-row">
      <span
        className="ob-health-dot"
        style={{ background: cfg.color, boxShadow: `0 0 6px ${cfg.color}88` }}
      />
      <span className="ob-health-label">{label}</span>
      <span className="ob-health-status" style={{ color: cfg.color }}>
        {cfg.label}
      </span>
      {latency && <span className="ob-health-latency">{latency}</span>}
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────
export function ObservabilityPage() {
  const { stats, loading } = useModelStatus();

  // generate stable series for this render
  const alertVolData = useMemo(() => genSeries(24, 18, 14, 0.3), []);
  const responseData = useMemo(() => genSeries(24, 120, 60, 0), []);
  const accuracyData = useMemo(() => genSeries(24, 91.5, 1.5, 0), []);
  const fpData = useMemo(() => genSeries(24, 3.4, 0.8, 0), []);

  const accuracy = stats ? (stats.accuracy * 100).toFixed(1) : "—";
  const fp = stats ? ((stats.false_positive_rate ?? 0) * 100).toFixed(1) : "—";
  const fn_ = stats ? ((stats.false_negative_rate ?? 0) * 100).toFixed(1) : "—";

  return (
    <>
      <style>{CSS}</style>
      <div className="ob-root">
        {/* header */}
        <div className="ob-header">
          <div>
            <h1 className="ob-title">Observability</h1>
            <p className="ob-sub">
              System health · Grafana panels · Prometheus metrics
            </p>
          </div>
          <div className="ob-header-right">
            <span className="ob-grafana-badge">
              <svg
                width="10"
                height="10"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="8" x2="12" y2="12" />
                <line x1="12" y1="16" x2="12.01" y2="16" />
              </svg>
              Mock panels — swap for Grafana iframes when live
            </span>
          </div>
        </div>

        {/* top stat strip */}
        <div className="ob-stats-row">
          <StatCard
            label="Model Accuracy"
            value={loading ? "…" : accuracy}
            unit="%"
            color="var(--accent)"
            sub={`v${stats?.model_version ?? "—"}`}
          />
          <div className="ob-stats-div" />
          <StatCard
            label="False Positives"
            value={loading ? "…" : fp}
            unit="%"
            color="var(--warn)"
          />
          <div className="ob-stats-div" />
          <StatCard
            label="False Negatives"
            value={loading ? "…" : fn_}
            unit="%"
            color="var(--warn)"
          />
          <div className="ob-stats-div" />
          <StatCard
            label="Alerts Today"
            value={loading ? "…" : (stats?.alerts_today ?? "—")}
            color="var(--text-head)"
          />
          <div className="ob-stats-div" />
          <StatCard
            label="Open Incidents"
            value={loading ? "…" : (stats?.incidents_open ?? "—")}
            color="var(--danger)"
          />
          <div className="ob-stats-div" />
          <StatCard
            label="Training"
            value={stats?.training_active ? "Active" : "Idle"}
            color={stats?.training_active ? "var(--accent)" : "var(--text-muted)"}
          />
        </div>

        {/* system health */}
        <Panel
          title="System Health"
          color="var(--accent)"
          status="Nominal"
          icon={
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
            </svg>
          }
        >
          <div className="ob-health-grid">
            <HealthRow label="Suricata IDS" status="up" latency="2ms" />
            <HealthRow label="Wazuh SIEM" status="up" latency="8ms" />
            <HealthRow label="FastAPI Backend" status="up" latency="14ms" />
            <HealthRow label="WebSocket Server" status="up" latency="1ms" />
            <HealthRow label="ML Model (XGBoost)" status="up" latency="45ms" />
            <HealthRow label="OpenCanary Honeypot" status="up" latency="3ms" />
            <HealthRow
              label="Cuckoo Sandbox"
              status="degraded"
              latency="320ms"
            />
            <HealthRow label="VirusTotal API" status="up" latency="210ms" />
            <HealthRow label="PostgreSQL" status="up" latency="4ms" />
            <HealthRow label="Prometheus" status="up" latency="6ms" />
          </div>
        </Panel>

        {/* 2-col charts row */}
        <div className="ob-charts-row">
          {/* alert volume */}
          <Panel
            title="Alert Volume"
            color="var(--warn)"
            status="Live"
            icon={
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
                <path d="M13.73 21a2 2 0 0 1-3.46 0" />
              </svg>
            }
          >
            <div className="ob-chart-body">
              <ResponsiveContainer width="100%" height={160}>
                <BarChart
                  data={alertVolData}
                  margin={{ top: 8, right: 8, left: -28, bottom: 0 }}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="var(--border-subtle)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="time"
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    interval={5}
                  />
                  <YAxis
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip content={<ChartTooltip unit=" alerts" />} />
                  <Bar
                    dataKey="value"
                    fill="var(--warn)"
                    fillOpacity={0.7}
                    radius={[2, 2, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          {/* response time */}
          <Panel
            title="API Response Time"
            color="var(--info)"
            icon={
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <circle cx="12" cy="12" r="10" />
                <polyline points="12 6 12 12 16 14" />
              </svg>
            }
          >
            <div className="ob-chart-body">
              <ResponsiveContainer width="100%" height={160}>
                <AreaChart
                  data={responseData}
                  margin={{ top: 8, right: 8, left: -28, bottom: 0 }}
                >
                  <defs>
                    <linearGradient
                      id="ob-resp-grad"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop offset="5%" stopColor="var(--info)" stopOpacity={0.3} />
                      <stop
                        offset="95%"
                        stopColor="var(--info)"
                        stopOpacity={0.02}
                      />
                    </linearGradient>
                  </defs>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="var(--border-subtle)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="time"
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    interval={5}
                  />
                  <YAxis
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip content={<ChartTooltip unit="ms" />} />
                  <ReferenceLine
                    y={200}
                    stroke="var(--danger)"
                    strokeDasharray="3 3"
                    strokeWidth={1}
                  />
                  <Area
                    type="monotone"
                    dataKey="value"
                    stroke="var(--info)"
                    strokeWidth={1.5}
                    fill="url(#ob-resp-grad)"
                    dot={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Panel>
        </div>

        {/* 2-col charts row 2 */}
        <div className="ob-charts-row">
          {/* model accuracy over time */}
          <Panel
            title="Model Accuracy"
            color="var(--accent)"
            icon={
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
              </svg>
            }
          >
            <div className="ob-chart-body">
              <ResponsiveContainer width="100%" height={160}>
                <LineChart
                  data={accuracyData}
                  margin={{ top: 8, right: 8, left: -28, bottom: 0 }}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="var(--border-subtle)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="time"
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    interval={5}
                  />
                  <YAxis
                    domain={[85, 100]}
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => `${v}%`}
                  />
                  <Tooltip content={<ChartTooltip unit="%" />} />
                  <ReferenceLine
                    y={85}
                    stroke="var(--danger)"
                    strokeDasharray="3 3"
                    strokeWidth={1}
                    label={{
                      value: "min",
                      position: "insideTopRight",
                      fontSize: 7,
                      fill: "var(--danger)",
                      fontFamily: "DM Mono, monospace",
                    }}
                  />
                  <Line
                    type="monotone"
                    dataKey="value"
                    stroke="var(--accent)"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 3, strokeWidth: 0 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          {/* false positive rate */}
          <Panel
            title="False Positive Rate"
            color="var(--warn)"
            icon={
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                <line x1="12" y1="9" x2="12" y2="13" />
                <line x1="12" y1="17" x2="12.01" y2="17" />
              </svg>
            }
          >
            <div className="ob-chart-body">
              <ResponsiveContainer width="100%" height={160}>
                <AreaChart
                  data={fpData}
                  margin={{ top: 8, right: 8, left: -28, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="ob-fp-grad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--warn)" stopOpacity={0.3} />
                      <stop
                        offset="95%"
                        stopColor="var(--warn)"
                        stopOpacity={0.02}
                      />
                    </linearGradient>
                  </defs>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="var(--border-subtle)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="time"
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    interval={5}
                  />
                  <YAxis
                    tick={{
                      fontFamily: "DM Mono, monospace",
                      fontSize: 7,
                      fill: "var(--text-soft)",
                    }}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => `${v}%`}
                  />
                  <Tooltip content={<ChartTooltip unit="%" />} />
                  <ReferenceLine
                    y={5}
                    stroke="var(--danger)"
                    strokeDasharray="3 3"
                    strokeWidth={1}
                    label={{
                      value: "max",
                      position: "insideTopRight",
                      fontSize: 7,
                      fill: "var(--danger)",
                      fontFamily: "DM Mono, monospace",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="value"
                    stroke="var(--warn)"
                    strokeWidth={1.5}
                    fill="url(#ob-fp-grad)"
                    dot={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}

const CSS = `
.ob-root {
  padding: clamp(16px, 2vw, 28px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}

/* header */
.ob-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
.ob-title {
  font-family: var(--font-sans);
  font-size: clamp(22px, 2vw, 28px); font-weight: 700;
  color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.ob-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}
.ob-header-right { display: flex; align-items: center; }
.ob-grafana-badge {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.08em;
  color: var(--text-soft); border: 1px solid var(--border-subtle); border-radius: 2px; padding: 4px 10px;
}

/* stat strip */
.ob-stats-row {
  display: flex; align-items: stretch;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
  flex-wrap: wrap;
}
.ob-stat {
  flex: 1; min-width: 100px; padding: 14px 18px;
  display: flex; flex-direction: column; align-items: center; gap: 4px;
}
.ob-stat-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
}
.ob-stat-val {
  font-family: var(--font-sans); font-size: 24px; font-weight: 700; line-height: 1;
}
.ob-stat-unit { font-size: 14px; opacity: 0.7; margin-left: 1px; }
.ob-stat-sub {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft);
}
.ob-stats-div { width: 1px; background: var(--border-subtle); flex-shrink: 0; }

/* panel */
.ob-panel {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.ob-panel-header {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  padding: 11px 16px 10px; border-bottom: 1px solid;
}
.ob-panel-title {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted); flex: 1;
}
.ob-panel-status {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 2px 7px; border-radius: 2px; border: 1px solid;
}
.ob-panel-dot {
  width: 5px; height: 5px; border-radius: 50%;
  animation: obPulse 2s ease-in-out infinite;
}
@keyframes obPulse { 0%,100%{opacity:1} 50%{opacity:0.3} }
.ob-panel-badge {
  font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--text-soft); border: 1px solid var(--border-subtle);
  padding: 1px 6px; border-radius: 2px;
}

/* health */
.ob-health-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 0; padding: 8px 0;
}
.ob-health-row {
  display: flex; align-items: center; gap: 10px;
  padding: 9px 18px; border-bottom: 1px solid rgba(30,42,69,0.4);
  transition: background 0.15s;
}
.ob-health-row:hover { background: rgba(0,212,232,0.02); }
.ob-health-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.ob-health-label {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); flex: 1; font-weight: 700;
}
.ob-health-status {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; flex-shrink: 0;
}
.ob-health-latency {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-soft); min-width: 40px; text-align: right;
}

/* charts */
.ob-charts-row {
  display: grid; grid-template-columns: 1fr 1fr; gap: 16px;
}
.ob-chart-body { padding: 12px 8px 12px; }

@media (max-width: 1024px) { .ob-charts-row { grid-template-columns: 1fr; } }
@media (max-width: 640px) {
  .ob-root { padding: 14px; gap: 12px; }
  .ob-stats-row { flex-wrap: wrap; }
  .ob-stat { min-width: 80px; }
  .ob-stats-div { display: none; }
}
`;
