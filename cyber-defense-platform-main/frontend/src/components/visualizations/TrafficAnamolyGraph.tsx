// src/components/visualizations/TrafficAnamolyGraph.tsx
// note: filename keeps original typo "Anamoly" to match existing import paths
import { useMemo } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import type { Alert } from "../../types/alert";

interface TrafficAnomalyGraphProps {
  fullHeight?: boolean;
  alerts: Alert[];
}

const ANOMALY_THRESHOLD = 0.82;

function buildSeries(alerts: Alert[]) {
  if (!alerts.length) return [];

  // sort by time
  const sorted = [...alerts].sort(
    (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
  );

  // group into 16 time buckets, track avg confidence + anomaly flag
  const times = sorted.map((a) => new Date(a.timestamp).getTime());
  const min = times[0];
  const max = times[times.length - 1];
  const range = max - min || 1;
  const BUCKETS = 16;
  const bucketSize = range / BUCKETS;

  const buckets: { confidence: number[]; anomaly: number[]; count: number }[] =
    Array.from({ length: BUCKETS }, () => ({
      confidence: [],
      anomaly: [],
      count: 0,
    }));

  sorted.forEach((a) => {
    const t = new Date(a.timestamp).getTime();
    const idx = Math.min(Math.floor((t - min) / bucketSize), BUCKETS - 1);
    buckets[idx].confidence.push(a.confidence);
    buckets[idx].count++;
    if (a.type === "anomaly") buckets[idx].anomaly.push(a.confidence);
  });

  return buckets.map((b, i) => {
    const slotTime = new Date(min + i * bucketSize);
    const avg = b.confidence.length
      ? parseFloat(
          (
            b.confidence.reduce((s, v) => s + v, 0) / b.confidence.length
          ).toFixed(3),
        )
      : null;
    const anomalyAvg = b.anomaly.length
      ? parseFloat(
          (b.anomaly.reduce((s, v) => s + v, 0) / b.anomaly.length).toFixed(3),
        )
      : null;
    return {
      time: slotTime.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
      }),
      confidence: avg,
      anomaly: anomalyAvg,
      count: b.count,
    };
  });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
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
      {payload.map(
        (p: any) =>
          p.value != null && (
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
                  height: 2,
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
                {p.dataKey === "confidence" ? "Avg confidence" : "Anomaly conf"}
              </span>
              <span
                style={{
                  color: "var(--text-head)",
                  marginLeft: "auto",
                  paddingLeft: 12,
                }}
              >
                {(p.value * 100).toFixed(1)}%
              </span>
            </div>
          ),
      )}
    </div>
  );
}

export function TrafficAnomalyGraph({
  alerts,
  fullHeight = false,
}: TrafficAnomalyGraphProps) {
  const data = useMemo(() => buildSeries(alerts), [alerts]);
  const anomalyAlerts = alerts.filter((a) => a.type === "anomaly");
  const highConfidence = alerts.filter(
    (a) => a.confidence >= ANOMALY_THRESHOLD,
  );

  return (
    <>
      <style>{CSS}</style>
      <div className="tag-root">
        <div className="tag-header">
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
            <path d="M2 12h4l3-9 6 18 3-9h4" />
          </svg>
          <span className="tag-label">Traffic Anomaly</span>
          <div className="tag-stats">
            <span className="tag-stat">
              <span className="tag-stat-num">{anomalyAlerts.length}</span>{" "}
              anomalies
            </span>
            <span className="tag-divider" />
            <span className="tag-stat">
              <span className="tag-stat-num tag-stat-warn">
                {highConfidence.length}
              </span>{" "}
              high conf
            </span>
          </div>
        </div>

        <div className="tag-chart">
          <ResponsiveContainer width="100%" height={fullHeight ? 420 : 180}>
            <LineChart
              data={data}
              margin={{ top: 8, right: 12, left: -28, bottom: 0 }}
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
                  fontSize: 11,
                  fill: "var(--text-soft)",
                }}
                tickLine={false}
                axisLine={false}
              />
              <YAxis
                domain={[0.4, 1]}
                tickFormatter={(v) => `${Math.round(v * 100)}%`}
                tick={{
                  fontFamily: "DM Mono, monospace",
                  fontSize: 11,
                  fill: "var(--text-soft)",
                }}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip content={<CustomTooltip />} />

              {/* anomaly threshold line */}
              <ReferenceLine
                y={ANOMALY_THRESHOLD}
                stroke="var(--danger)"
                strokeDasharray="4 3"
                strokeWidth={1}
                label={{
                  value: "threshold",
                  position: "insideTopRight",
                  fontFamily: "DM Mono, monospace",
                  fontSize: 11,
                  fill: "var(--danger)",
                  opacity: 0.7,
                }}
              />

              {/* overall confidence */}
              <Line
                type="monotone"
                dataKey="confidence"
                stroke="var(--accent)"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4, fill: "var(--accent)", strokeWidth: 0 }}
                connectNulls
              />

              {/* anomaly type confidence */}
              <Line
                type="monotone"
                dataKey="anomaly"
                stroke="var(--danger)"
                strokeWidth={1.5}
                strokeDasharray="4 2"
                dot={false}
                activeDot={{ r: 3, fill: "var(--danger)", strokeWidth: 0 }}
                connectNulls
              />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="tag-footer">
          <span className="tag-leg-item">
            <span className="tag-leg-line" style={{ background: "var(--accent)" }} />
            Avg confidence
          </span>
          <span className="tag-leg-item">
            <span
              className="tag-leg-line tag-leg-dashed"
              style={{ background: "var(--danger)" }}
            />
            Anomaly confidence
          </span>
          <span className="tag-leg-item">
            <span
              className="tag-leg-line tag-leg-dashed"
              style={{ background: "var(--danger)", opacity: 0.5 }}
            />
            Threshold {Math.round(ANOMALY_THRESHOLD * 100)}%
          </span>
        </div>
      </div>
    </>
  );
}

const CSS = `
.tag-root {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.tag-header {
  display: flex; align-items: center; gap: 7px;
  padding: 12px 16px 10px; border-bottom: 1px solid var(--border-subtle); flex-wrap: wrap;
}
.tag-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted); flex: 1;
}
.tag-stats { display: flex; align-items: center; gap: 8px; }
.tag-stat {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-muted);
}
.tag-stat-num { color: var(--text-head); font-weight: 700; }
.tag-stat-warn { color: var(--danger) !important; }
.tag-divider { width: 1px; height: 10px; background: var(--border-subtle); }
.tag-chart { padding: 12px 8px 0; }
.tag-footer {
  display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
  padding: 8px 16px 12px;
}
.tag-leg-item {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
}
.tag-leg-line {
  width: 16px; height: 2px; border-radius: 1px; flex-shrink: 0;
}
.tag-leg-dashed {
  background: repeating-linear-gradient(90deg, currentColor 0, currentColor 4px, transparent 4px, transparent 7px) !important;
  height: 2px;
}
`;
