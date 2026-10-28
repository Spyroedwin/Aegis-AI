// src/components/visualizations/Attacktimeline.tsx
import { useMemo } from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import type { Alert } from "../../types/alert";

interface AttackTimelineProps {
  fullHeight?: boolean;
  alerts: Alert[];
}

const SEV_COLORS = {
  critical: "var(--danger)",
  high: "var(--warn)",
  medium: "var(--warn)",
  low: "var(--text-dim)",
};

// bucket alerts into ~12 time slots
function bucketAlerts(alerts: Alert[]) {
  if (!alerts.length) return [];

  const times = alerts.map((a) => new Date(a.timestamp).getTime());
  const min = Math.min(...times);
  const max = Math.max(...times);
  const range = max - min || 1;
  const BUCKETS = 14;
  const bucketSize = range / BUCKETS;

  const slots: Record<number, Record<string, number>> = {};
  for (let i = 0; i < BUCKETS; i++) {
    slots[i] = { critical: 0, high: 0, medium: 0, low: 0 };
  }

  alerts.forEach((a) => {
    const t = new Date(a.timestamp).getTime();
    const idx = Math.min(Math.floor((t - min) / bucketSize), BUCKETS - 1);
    slots[idx][a.severity] = (slots[idx][a.severity] ?? 0) + 1;
  });

  return Object.entries(slots).map(([i, counts]) => {
    const slotTime = new Date(min + Number(i) * bucketSize);
    return {
      time: slotTime.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
      }),
      ...counts,
    };
  });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  const total = payload.reduce((s: number, p: any) => s + (p.value ?? 0), 0);
  return (
    <div
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
        borderRadius: 2,
        padding: "8px 12px",
        fontFamily: "var(--font-mono)",
        fontSize: 10,
      }}
    >
      <p style={{ color: "var(--text-muted)", marginBottom: 6, letterSpacing: "0.1em" }}>
        {label}
      </p>
      {payload.map((p: any) => (
        <div
          key={p.dataKey}
          style={{
            display: "flex",
            gap: 8,
            alignItems: "center",
            marginBottom: 2,
          }}
        >
          <span
            style={{
              width: 8,
              height: 8,
              borderRadius: 1,
              background: p.color,
              flexShrink: 0,
            }}
          />
          <span
            style={{
              color: "var(--text-muted)",
              textTransform: "uppercase",
              letterSpacing: "0.08em",
            }}
          >
            {p.dataKey}
          </span>
          <span
            style={{ color: "var(--text-head)", marginLeft: "auto", paddingLeft: 16 }}
          >
            {p.value}
          </span>
        </div>
      ))}
      <div
        style={{
          borderTop: "1px solid var(--border-subtle)",
          marginTop: 6,
          paddingTop: 6,
          color: "var(--accent)",
          letterSpacing: "0.08em",
        }}
      >
        Total {total}
      </div>
    </div>
  );
}

export function AttackTimeline({
  alerts,
  fullHeight = false,
}: AttackTimelineProps) {
  const data = useMemo(() => bucketAlerts(alerts), [alerts]);

  return (
    <>
      <style>{CSS}</style>
      <div className="atl-root">
        <div className="atl-header">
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
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
          </svg>
          <span className="atl-label">Attack Timeline</span>
          <span className="atl-count">{alerts.length} events</span>
        </div>
        <div className="atl-chart">
          <ResponsiveContainer width="100%" height={fullHeight ? 420 : 180}>
            <AreaChart
              data={data}
              margin={{ top: 8, right: 8, left: -28, bottom: 0 }}
            >
              <defs>
                {Object.entries(SEV_COLORS).map(([sev, color]) => (
                  <linearGradient
                    key={sev}
                    id={`atl-grad-${sev}`}
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="5%" stopColor={color} stopOpacity={0.3} />
                    <stop offset="95%" stopColor={color} stopOpacity={0.02} />
                  </linearGradient>
                ))}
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
                  fontSize: 11,
                  fill: "var(--text-soft)",
                }}
                tickLine={false}
                axisLine={false}
              />
              <YAxis
                tick={{
                  fontFamily: "DM Mono, monospace",
                  fontSize: 11,
                  fill: "var(--text-soft)",
                }}
                tickLine={false}
                axisLine={false}
                allowDecimals={false}
              />
              <Tooltip content={<CustomTooltip />} />
              {(["low", "medium", "high", "critical"] as const).map((sev) => (
                <Area
                  key={sev}
                  type="monotone"
                  dataKey={sev}
                  stackId="1"
                  stroke={SEV_COLORS[sev]}
                  strokeWidth={1.5}
                  fill={`url(#atl-grad-${sev})`}
                  dot={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                />
              ))}
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="atl-legend">
          {Object.entries(SEV_COLORS).map(([sev, color]) => (
            <span key={sev} className="atl-leg-item">
              <span className="atl-leg-dot" style={{ background: color }} />
              {sev}
            </span>
          ))}
        </div>
      </div>
    </>
  );
}

const CSS = `
.atl-root {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  display: flex; flex-direction: column; overflow: hidden;
}
.atl-header {
  display: flex; align-items: center; gap: 7px;
  padding: 12px 16px 10px; border-bottom: 1px solid var(--border-subtle);
}
.atl-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted); flex: 1;
}
.atl-count {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft);
}
.atl-chart { padding: 12px 8px 0; }
.atl-legend {
  display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
  padding: 8px 16px 12px;
}
.atl-leg-item {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
}
.atl-leg-dot { width: 7px; height: 7px; border-radius: 1px; flex-shrink: 0; }
`;
