// src/components/visualizations/AttackTypeChart.tsx
import { useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import type { Alert } from "../../types/alert";
import { authHeaders, BASE_URL } from "../../api/apiClient";

const TYPE_COLORS: Record<string, string> = {
  dos: "var(--danger)",
  bruteforce: "var(--warn)",
  scan: "var(--info)",
  c2: "var(--warn)",
  malware: "var(--danger)",
  insider: "var(--accent)",
  honeypot: "var(--accent)",
  anomaly: "var(--accent)",
};

const TYPE_LABELS: Record<string, string> = {
  dos: "DoS",
  bruteforce: "Brute Force",
  scan: "Port Scan",
  c2: "C2",
  malware: "Malware",
  insider: "Insider",
  honeypot: "Honeypot",
  anomaly: "Anomaly",
};

interface ChartDatum {
  type: string;
  label: string;
  count: number;
  color: string;
}

function aggregateAlerts(alerts: Alert[]): ChartDatum[] {
  const counts: Record<string, number> = {};
  for (const alert of alerts) {
    counts[alert.type] = (counts[alert.type] ?? 0) + 1;
  }
  return Object.entries(counts)
    .map(([type, count]) => ({
      type,
      count,
      label: TYPE_LABELS[type] ?? type,
      color: TYPE_COLORS[type] ?? "var(--text-muted)",
    }))
    .sort((a, b) => b.count - a.count);
}

async function fetchAlertTypes(): Promise<ChartDatum[]> {
  const res = await fetch(`${BASE_URL}/alerts?limit=200`, {
    headers: authHeaders(),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(
      (err as { message?: string }).message ?? `Failed (${res.status})`,
    );
  }
  const json: { data: Alert[] } = await res.json();
  return aggregateAlerts(json.data);
}

interface TooltipProps {
  active?: boolean;
  payload?: Array<{ value: number; payload: ChartDatum }>;
}
function CustomTooltip({ active, payload }: TooltipProps) {
  if (!active || !payload?.length) return null;
  const d = payload[0].payload;
  return (
    <div
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
        borderRadius: 2,
        padding: "8px 12px",
        fontFamily: "DM Mono, monospace",
        display: "flex",
        flexDirection: "column",
        gap: 2,
      }}
    >
      <span
        style={{
          fontSize: 10,
          letterSpacing: "0.1em",
          textTransform: "uppercase",
          color: d.color,
        }}
      >
        {d.label}
      </span>
      <span style={{ fontSize: 12, color: "var(--text-head)", fontWeight: 700 }}>
        {d.count} alerts
      </span>
    </div>
  );
}

interface AttackTypeChartProps {
  mockAlerts?: Alert[];
}

export function AttackTypeChart({ mockAlerts }: AttackTypeChartProps) {
  const [data, setData] = useState<ChartDatum[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (mockAlerts) {
      setData(aggregateAlerts(mockAlerts));
      setLoading(false);
      return;
    }
    fetchAlertTypes()
      .then(setData)
      .catch((err) =>
        setError(err instanceof Error ? err.message : "Failed to load"),
      )
      .finally(() => setLoading(false));
  }, [mockAlerts]);

  return (
    <>
      <style>{CSS}</style>
      <div className="atc-root">
        <div className="atc-header">
          <div className="atc-title-row">
            <span className="atc-icon">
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
                <rect x="2" y="3" width="4" height="18" rx="1" />
                <rect x="9" y="8" width="4" height="13" rx="1" />
                <rect x="16" y="13" width="4" height="8" rx="1" />
              </svg>
            </span>
            <span className="atc-label">Attack Type Breakdown</span>
          </div>
          <span className="atc-sub">last 200 alerts</span>
        </div>

        <div className="atc-body">
          {loading && (
            <div className="atc-state">
              <span className="atc-spinner" />
              <span>Loading…</span>
            </div>
          )}
          {error && !loading && (
            <div className="atc-state atc-error">⚠ {error}</div>
          )}
          {!loading && !error && data.length === 0 && (
            <div className="atc-state atc-empty">No alert data yet</div>
          )}
          {!loading && !error && data.length > 0 && (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart
                data={data}
                margin={{ top: 4, right: 4, left: -28, bottom: 0 }}
                barCategoryGap="28%"
              >
                <XAxis
                  dataKey="label"
                  tick={{
                    fill: "var(--text-muted)",
                    fontSize: 11,
                    fontFamily: "DM Mono, monospace",
                  }}
                  axisLine={{ stroke: "var(--border-subtle)" }}
                  tickLine={false}
                />
                <YAxis
                  tick={{
                    fill: "var(--text-soft)",
                    fontSize: 11,
                    fontFamily: "DM Mono, monospace",
                  }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  content={<CustomTooltip />}
                  cursor={{ fill: "rgba(255,255,255,0.03)" }}
                />
                <Bar dataKey="count" radius={[2, 2, 0, 0]}>
                  {data.map((entry) => (
                    <Cell key={entry.type} fill={entry.color} opacity={0.85} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        {!loading && !error && data.length > 0 && (
          <div className="atc-legend">
            {data.map((d) => (
              <div key={d.type} className="atc-legend-item">
                <span
                  className="atc-legend-dot"
                  style={{ background: d.color }}
                />
                <span className="atc-legend-label">{d.label}</span>
                <span className="atc-legend-count">{d.count}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
.atc-root { background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; padding:20px; font-family:var(--font-mono); display:flex; flex-direction:column; gap:14px; position:relative; overflow:hidden; }
.atc-root::before { content:''; position:absolute; inset:0; background-image:linear-gradient(rgba(0,212,232,0.015) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,232,0.015) 1px,transparent 1px); background-size:32px 32px; pointer-events:none; }
.atc-header { display:flex; align-items:center; justify-content:space-between; position:relative; }
.atc-title-row { display:flex; align-items:center; gap:7px; }
.atc-icon { display:flex; align-items:center; }
.atc-label { font-size:11px; letter-spacing:0.18em; text-transform:uppercase; color:var(--text-muted); }
.atc-sub { font-size:11px; letter-spacing:0.08em; color:var(--text-soft); text-transform:uppercase; }
.atc-body { position:relative; min-height:220px; display:flex; align-items:center; justify-content:center; }
.atc-state { display:flex; align-items:center; gap:10px; font-size:11px; color:var(--text-muted); letter-spacing:0.05em; }
.atc-error { color:var(--danger); } .atc-empty { color:var(--text-soft); }
.atc-spinner { display:inline-block; width:14px; height:14px; border:2px solid var(--border-subtle); border-top-color:var(--accent); border-radius:50%; animation:atcSpin 0.7s linear infinite; flex-shrink:0; }
@keyframes atcSpin { to{transform:rotate(360deg)} }
.atc-legend { display:flex; flex-wrap:wrap; gap:6px 12px; padding-top:12px; border-top:1px solid var(--border-subtle); }
.atc-legend-item { display:flex; align-items:center; gap:5px; font-size:11px; letter-spacing:0.05em; text-transform:uppercase; }
.atc-legend-dot { width:6px; height:6px; border-radius:50%; flex-shrink:0; }
.atc-legend-label { color:var(--text-muted); } .atc-legend-count { color:var(--text-head); font-weight:700; }
`;
