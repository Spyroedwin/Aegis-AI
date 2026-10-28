// src/components/ui/ModelStatsCard.tsx

import { useModelStatus } from "../../hooks/useModelStatus";

function fmt(n: number | undefined, digits = 1): string {
  if (n === undefined || n === null) return "—";
  return (n * 100).toFixed(digits) + "%";
}

function fmtCount(n: number | undefined): string {
  if (n === undefined || n === null) return "—";
  return n.toLocaleString();
}

function fmtDate(iso: string | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ModelStatsCard() {
  const { stats, loading, error, lastUpdated, refresh } = useModelStatus();

  return (
    <>
      <style>{CSS}</style>

      <div className="msc-root">
        {/* ── HEADER ── */}
        <div className="msc-header">
          <div className="msc-title-row">
            <span className="msc-icon" aria-hidden="true">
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
            </span>
            <span className="msc-label">Model Performance</span>
            {stats?.training_active && (
              <span className="msc-pill msc-pill-active">
                <span className="msc-pulse" />
                Training
              </span>
            )}
          </div>

          <button
            className="msc-refresh-btn"
            onClick={refresh}
            disabled={loading}
            aria-label="Refresh model stats"
            title="Refresh"
          >
            <svg
              width="12"
              height="12"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              className={loading ? "msc-spin" : ""}
            >
              <polyline points="23 4 23 10 17 10" />
              <polyline points="1 20 1 14 7 14" />
              <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
            </svg>
          </button>
        </div>

        {/* ── BODY ── */}
        {error ? (
          <div className="msc-error">⚠ {error}</div>
        ) : (
          <>
            {/* Accuracy bar */}
            <div className="msc-accuracy-wrap">
              <div className="msc-accuracy-label">
                <span>Accuracy</span>
                <span className="msc-accuracy-val">
                  {loading ? "—" : fmt(stats?.accuracy)}
                </span>
              </div>
              <div className="msc-bar-track">
                <div
                  className="msc-bar-fill"
                  style={{
                    width: loading ? "0%" : `${(stats?.accuracy ?? 0) * 100}%`,
                  }}
                />
              </div>
            </div>

            {/* Metrics grid */}
            <div className="msc-grid">
              <MetricTile
                label="False Positives"
                value={loading ? "—" : fmt(stats?.false_positive_rate)}
                accent="var(--danger)"
              />
              <MetricTile
                label="False Negatives"
                value={loading ? "—" : fmt(stats?.false_negative_rate)}
                accent="var(--warn)"
              />
              <MetricTile
                label="Alerts Today"
                value={loading ? "—" : fmtCount(stats?.alerts_today)}
                accent="var(--accent)"
              />
              <MetricTile
                label="Open Incidents"
                value={loading ? "—" : fmtCount(stats?.incidents_open)}
                accent="var(--info)"
              />
            </div>

            {/* Footer */}
            <div className="msc-footer">
              <div className="msc-footer-row">
                <span className="msc-footer-label">Version</span>
                <span className="msc-footer-val msc-mono">
                  {stats?.model_version ?? "—"}
                </span>
              </div>
              <div className="msc-footer-row">
                <span className="msc-footer-label">Last retrain</span>
                <span className="msc-footer-val msc-mono">
                  {stats?.last_retrain ? fmtDate(stats.last_retrain) : "—"}
                </span>
              </div>
              {lastUpdated && (
                <div className="msc-footer-row msc-footer-updated">
                  <span className="msc-footer-label">Polled</span>
                  <span className="msc-footer-val msc-mono">
                    {lastUpdated.toLocaleTimeString(undefined, {
                      hour: "2-digit",
                      minute: "2-digit",
                      second: "2-digit",
                    })}
                  </span>
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </>
  );
}

/* ── sub-component ── */
function MetricTile({
  label,
  value,
  accent,
}: {
  label: string;
  value: string;
  accent: string;
}) {
  return (
    <div className="msc-tile" style={{ borderTopColor: accent }}>
      <span className="msc-tile-val" style={{ color: accent }}>
        {value}
      </span>
      <span className="msc-tile-label">{label}</span>
    </div>
  );
}

/* ── CSS ── */
const CSS = `
.msc-root {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: 20px;
  font-family: var(--font-mono);
  display: flex;
  flex-direction: column;
  gap: 16px;
  position: relative;
  overflow: hidden;
}

.msc-root::before {
  content: '';
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0,212,232,0.015) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,232,0.015) 1px, transparent 1px);
  background-size: 32px 32px;
  pointer-events: none;
}

/* header */
.msc-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  position: relative;
}

.msc-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.msc-icon {
  display: flex;
  align-items: center;
  justify-content: center;
}

.msc-label {
  font-size: 14px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-muted);
}

.msc-pill {
  font-size: 14px;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  padding: 2px 7px;
  border-radius: 2px;
  border: 1px solid;
  display: flex;
  align-items: center;
  gap: 5px;
}

.msc-pill-active {
  color: var(--accent);
  border-color: rgba(0,212,232,0.25);
  background: rgba(0,212,232,0.05);
}

.msc-pulse {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--accent);
  animation: mscPulse 1.4s ease-in-out infinite;
  flex-shrink: 0;
}

@keyframes mscPulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.35; transform: scale(0.7); }
}

.msc-refresh-btn {
  background: none;
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: 5px;
  cursor: pointer;
  color: var(--text-muted);
  display: flex;
  align-items: center;
  transition: color 0.2s, border-color 0.2s;
}

.msc-refresh-btn:hover:not(:disabled) {
  color: var(--accent);
  border-color: rgba(0,212,232,0.3);
}

.msc-refresh-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.msc-spin {
  animation: mscSpin 0.8s linear infinite;
}

@keyframes mscSpin {
  to { transform: rotate(360deg); }
}

/* accuracy bar */
.msc-accuracy-wrap {
  position: relative;
}

.msc-accuracy-label {
  display: flex;
  justify-content: space-between;
  font-size: 14px;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 7px;
}

.msc-accuracy-val {
  color: var(--accent);
  font-size: 14px;
}

.msc-bar-track {
  height: 4px;
  background: var(--border-subtle);
  border-radius: 2px;
  overflow: hidden;
}

.msc-bar-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--accent), var(--info));
  border-radius: 2px;
  transition: width 0.8s ease;
  box-shadow: 0 0 8px rgba(0,212,232,0.4);
}

/* metrics grid */
.msc-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.msc-tile {
  background: rgba(14,18,32,0.7);
  border: 1px solid var(--border-subtle);
  border-top-width: 2px;
  border-radius: 2px;
  padding: 10px 12px 9px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.msc-tile-val {
  font-family: var(--font-sans);
  font-size: 18px;
  font-weight: 700;
  line-height: 1;
}

.msc-tile-label {
  font-size: 14px;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--text-muted);
}

/* footer */
.msc-footer {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding-top: 12px;
  border-top: 1px solid var(--border-subtle);
}

.msc-footer-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.msc-footer-label {
  font-size: 14px;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--text-soft);
}

.msc-footer-val {
  font-size: 14px;
  color: var(--text-muted);
}

.msc-footer-updated .msc-footer-val {
  color: rgba(0,212,232,0.5);
}

.msc-mono {
  font-family: var(--font-mono);
}

/* error */
.msc-error {
  font-size: 14px;
  color: var(--danger);
  padding: 10px 12px;
  border: 1px solid rgba(224,60,82,0.2);
  border-radius: 2px;
  background: rgba(224,60,82,0.04);
  letter-spacing: 0.03em;
}
`;
