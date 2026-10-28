// src/components/ui/TopBar.tsx
import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import { useTheme } from "../../context/ThemeContext";

const ROUTE_META: Record<string, { title: string; sub: string }> = {
  "/alerts": { title: "Alerts", sub: "Live detections & alert history" },
  "/alerts/timeline": { title: "Attack Timeline", sub: "Severity distribution over time" },
  "/alerts/map": { title: "Threat Map", sub: "IP graph · attacker to target · force layout" },
  "/alerts/anomaly": { title: "Traffic Anomaly", sub: "Confidence scoring · anomaly detection" },
  "/incidents": { title: "Incidents", sub: "Correlated incident records" },
  "/hitl": { title: "HITL Queue", sub: "Human-in-the-loop approvals" },
  "/threat-intel": { title: "Threat Intel", sub: "IOC enrichment · VirusTotal · AbuseIPDB" },
  "/forensics": { title: "Forensics", sub: "Attack chain & evidence export" },
  "/control": { title: "Control Panel", sub: "Rules · AI training · Response config" },
  "/signatures": { title: "Signatures", sub: "AI-generated Suricata rules" },
  "/cves": { title: "CVEs", sub: "Vulnerability scanner · Trivy" },
  "/observability": { title: "Observability", sub: "Grafana · Prometheus · Health checks" },
  "/sandbox": { title: "Sandbox", sub: "Cuckoo malware analysis · static · dynamic · IOCs" },
};

interface TopBarProps {
  onMenuClick?: () => void;
}

export function TopBar({ onMenuClick }: TopBarProps) {
  const { pathname } = useLocation();
  const { auth } = useAuth();
  const { isDark, toggleTheme } = useTheme();
  const meta = ROUTE_META[pathname] ?? { title: "Dashboard", sub: "Autonomous AI Cyber Defense" };

  const [now, setNow] = useState(() => formatTime());
  useEffect(() => {
    const t = setInterval(() => setNow(formatTime()), 1000);
    return () => clearInterval(t);
  }, []);

  return (
    <>
      <style>{CSS}</style>
      <header className="tb-root">
        <div className="tb-left">
          <button className="tb-hamburger" onClick={onMenuClick} aria-label="Open menu">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <line x1="3" y1="6" x2="21" y2="6" />
              <line x1="3" y1="12" x2="21" y2="12" />
              <line x1="3" y1="18" x2="21" y2="18" />
            </svg>
          </button>

          <div className="tb-title-group">
            <h1 className="tb-title">{meta.title}</h1>
            <span className="tb-sep">/</span>
            <p className="tb-sub">{meta.sub}</p>
          </div>
        </div>

        <div className="tb-right">
          <div className="tb-status">
            <span className="tb-status-dot" />
            <span className="tb-status-label">Nominal</span>
          </div>
          <div className="tb-divider" />
          <span className="tb-time">{now}</span>
          <div className="tb-divider" />

          {/* ── Theme toggle ── */}
          <button
            className="tb-theme-toggle"
            onClick={toggleTheme}
            aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
            title={isDark ? "Light mode" : "Dark mode"}
          >
            {isDark ? (
              /* Sun icon — shown in dark mode to switch to light */
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="5" />
                <line x1="12" y1="1" x2="12" y2="3" />
                <line x1="12" y1="21" x2="12" y2="23" />
                <line x1="4.22" y1="4.22" x2="5.64" y2="5.64" />
                <line x1="18.36" y1="18.36" x2="19.78" y2="19.78" />
                <line x1="1" y1="12" x2="3" y2="12" />
                <line x1="21" y1="12" x2="23" y2="12" />
                <line x1="4.22" y1="19.78" x2="5.64" y2="18.36" />
                <line x1="18.36" y1="5.64" x2="19.78" y2="4.22" />
              </svg>
            ) : (
              /* Moon icon — shown in light mode to switch to dark */
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
              </svg>
            )}
          </button>

          <div className="tb-divider" />
          <div className="tb-role-chip" data-role={auth?.user.role}>
            {auth?.user.role ?? "viewer"}
          </div>
        </div>
      </header>
    </>
  );
}

function formatTime(): string {
  return new Date().toLocaleString(undefined, {
    weekday: "short",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

const CSS = `
.tb-root {
  height: 50px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-subtle);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 18px; flex-shrink: 0; gap: 12px;
  position: sticky; top: 0; z-index: 10;
  box-shadow: 0 1px 0 var(--border-faint), 0 2px 12px rgba(0,0,0,0.3);
}

.tb-left { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1; }

.tb-hamburger {
  display: none; align-items: center; justify-content: center;
  background: none; border: 1px solid var(--border-subtle); border-radius: var(--r-sm);
  padding: 5px; color: var(--text-muted); cursor: pointer; flex-shrink: 0;
  transition: color 0.2s, border-color 0.2s;
}
.tb-hamburger:hover { color: var(--accent-text); border-color: var(--accent-border); }
@media (max-width: 768px) { .tb-hamburger { display: flex; } }

.tb-title-group {
  display: flex; align-items: baseline; gap: 8px; min-width: 0;
}

.tb-title {
  font-family: var(--font-display);
  font-size: var(--text-md); font-weight: 700;
  color: var(--text-head); margin: 0;
  white-space: nowrap; flex-shrink: 0;
  letter-spacing: -0.01em;
}

.tb-sep {
  font-family: var(--font-mono);
  font-size: var(--text-sm); color: var(--text-soft);
  flex-shrink: 0;
}

.tb-sub {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.06em; color: var(--text-muted); margin: 0;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}

.tb-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }

.tb-status { display: flex; align-items: center; gap: 5px; }
.tb-status-dot {
  width: 5px; height: 5px; border-radius: 50%; background: var(--safe);
  box-shadow: 0 0 6px var(--safe);
  animation: tbPulse 3s ease-in-out infinite; flex-shrink: 0;
}
@keyframes tbPulse { 0%,100%{opacity:1} 50%{opacity:0.4} }
.tb-status-label {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.08em; color: var(--safe); opacity: 0.75;
}

.tb-time {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.06em; color: var(--text-muted); white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.tb-divider { width: 1px; height: 16px; background: var(--border-subtle); flex-shrink: 0; }

/* ── Theme toggle button ── */
.tb-theme-toggle {
  display: flex; align-items: center; justify-content: center;
  background: none; border: 1px solid var(--border-subtle); border-radius: var(--r-sm);
  padding: 5px; color: var(--text-muted); cursor: pointer; flex-shrink: 0;
  transition: color 0.2s, border-color 0.2s, background 0.2s;
}
.tb-theme-toggle:hover {
  color: var(--accent-text);
  border-color: var(--accent-border);
  background: var(--accent-dim);
}

.tb-role-chip {
  font-family: var(--font-mono); font-size: var(--text-xs); font-weight: 500;
  letter-spacing: 0.12em; text-transform: uppercase;
  padding: 3px 8px; border-radius: var(--r-sm); border: 1px solid;
}
.tb-role-chip[data-role="admin"]   { color: var(--danger-bright); border-color: var(--danger-border); background: var(--danger-dim); }
.tb-role-chip[data-role="analyst"] { color: var(--accent-text);   border-color: var(--accent-border); background: var(--accent-dim); }
.tb-role-chip[data-role="viewer"]  { color: var(--text-muted);    border-color: var(--border-subtle); background: transparent; }

@media (max-width: 768px) {
  .tb-time    { display: none; }
  .tb-sub     { display: none; }
  .tb-sep     { display: none; }
  .tb-status  { display: none; }
  .tb-divider { display: none; }
}
`;
