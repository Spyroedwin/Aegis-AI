// src/pages/AlertsPage.tsx
import { useEffect, useMemo, useRef, useState } from "react";
import { NavLink, Outlet, useMatch } from "react-router-dom";
import { AlertFeed } from "../components/alerts/AlertFeed";
import {
  AlertFilterPanel,
  DEFAULT_FILTERS,
} from "../components/alerts/AlertFilterPanel";
import type { AlertFilters } from "../components/alerts/AlertFilterPanel";
import { AttackTypeChart } from "../components/visualizations/AttackTypeChart";
import { ModelStatsCard } from "../components/ui/ModelStatsCard";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { generateMockAlerts } from "../api/mockData";
import { getAlerts } from "../api/alerts";
import { getToken, BASE_WS } from "../api/apiClient";
import type { Alert } from "../types/alert";
import { useAegisChat } from "../context/AegisChatContext";

const MAX_BUFFER = 200;

function applyFilters(alerts: Alert[], filters: AlertFilters): Alert[] {
  return alerts.filter((a) => {
    if (filters.severity !== "all" && a.severity !== filters.severity)
      return false;
    if (filters.type !== "all" && a.type !== filters.type) return false;
    if (filters.search) {
      const q = filters.search.toLowerCase();
      if (
        !a.src_ip.includes(q) &&
        !a.dst_ip.includes(q) &&
        !a.mitre_tactic?.toLowerCase().includes(q) &&
        !a.rule_triggered?.toLowerCase().includes(q) &&
        !a.type.includes(q)
      )
        return false;
    }
    return true;
  });
}

const VIZ_LINKS = [
  { to: "/alerts/timeline", label: "Attack Timeline" },
  { to: "/alerts/map", label: "Threat Map" },
  { to: "/alerts/anomaly", label: "Traffic Anomaly" },
];

export function AlertsPage() {
  // ── alert state ──────────────────────────────────────────────
  const [allAlerts, setAllAlerts] = useState<Alert[]>(() =>
    IS_MOCK_AUTH ? generateMockAlerts(60) : [],
  );
  const [wsConnected, setWsConnected] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const { setPageSnapshot } = useAegisChat();

  // Push live alerts into AEGIS-AI context
  useEffect(() => {
    setPageSnapshot({ pageName: "Alerts", alerts: allAlerts.slice(0, 50) });
  }, [allAlerts]); // eslint-disable-line react-hooks/exhaustive-deps

  // ── initial REST fetch (history) ─────────────────────────────
  useEffect(() => {
    if (IS_MOCK_AUTH) return;

    getAlerts({ limit: 200 })
      .then((res) => setAllAlerts(res.data))
      .catch((err) =>
        setLoadError(
          err instanceof Error ? err.message : "Failed to load alerts",
        ),
      );
  }, []);

  // ── WebSocket (live feed) ─────────────────────────────────────
  useEffect(() => {
    if (IS_MOCK_AUTH) return;

    const token = getToken() ?? "";
    // FIX 2: Corrected path — backend mounts at /v1/ws/alerts (main.py).
    // Previous path was /alerts/ws/alerts which does not exist.
    const ws = new WebSocket(
      `${BASE_WS}/ws/alerts?token=${encodeURIComponent(token)}`,
    );

    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onerror = () => setWsConnected(false);

    ws.onmessage = (e) => {
      try {
        const incoming = JSON.parse(e.data as string);

        // Skip non-alert events emitted by the decision engine
        // (auto_response, hitl_required) — they don't have severity
        if (!incoming.severity) return;

        const alert = incoming as Alert;
        setAllAlerts((prev) => {
          const next = [alert, ...prev];
          return next.length > MAX_BUFFER ? next.slice(0, MAX_BUFFER) : next;
        });
      } catch {
        /* ignore malformed frames */
      }
    };

    wsRef.current = ws;
    return () => {
      ws.close();
      wsRef.current = null;
    };
  }, []);

  // ── filters ───────────────────────────────────────────────────
  const [filters, setFilters] = useState<AlertFilters>(DEFAULT_FILTERS);
  const filtered = useMemo(
    () => applyFilters(allAlerts, filters),
    [allAlerts, filters],
  );

  // detect if we're on a viz sub-page
  const onSubPage = !!useMatch("/alerts/:viz");

  const liveLabel = IS_MOCK_AUTH
    ? "Mock Data"
    : wsConnected
      ? "WebSocket Live"
      : "Reconnecting…";

  return (
    <>
      <style>{CSS}</style>
      <div className="ap-root">
        {/* header */}
        <div className="ap-header">
          <div className="ap-header-left">
            <h1 className="ap-title">Alerts</h1>
            <p className="ap-sub">Live detections · alert history</p>
          </div>
          <div className="ap-header-pills">
            <span className="ap-pill">Suricata IDS</span>
            <span className="ap-pill">Wazuh SIEM</span>
            <span
              className={`ap-pill ap-pill-live ${!IS_MOCK_AUTH && !wsConnected ? "ap-pill-warn" : ""}`}
            >
              <span className="ap-live-dot" />
              {liveLabel}
            </span>
          </div>
        </div>

        {/* load error banner */}
        {loadError && <div className="ap-error-banner">⚠ {loadError}</div>}

        {/* viz sub-nav */}
        <div className="ap-viz-nav">
          <span className="ap-viz-nav-label">Visualizations</span>
          {VIZ_LINKS.map((l) => (
            <NavLink
              key={l.to}
              to={l.to}
              className={({ isActive }) =>
                `ap-viz-link${isActive ? " ap-viz-link-active" : ""}`
              }
            >
              {l.label}
            </NavLink>
          ))}
        </div>

        {/* viz sub-page — only shown when on /alerts/timeline etc */}
        {onSubPage && (
          <div className="ap-subpage">
            <Outlet context={{ alerts: filtered }} />
          </div>
        )}

        {/* top row: model stats + attack type chart */}
        <div className="ap-top-row">
          <div className="ap-model-col">
            <ModelStatsCard />
          </div>
          <div className="ap-chart-col">
            {/* pass allAlerts so chart aggregates in-memory; no extra fetch needed */}
            <AttackTypeChart
              mockAlerts={allAlerts.length > 0 ? allAlerts : undefined}
            />
          </div>
        </div>

        {/* filter + feed */}
        <div className="ap-feed-section">
          <AlertFilterPanel
            filters={filters}
            onChange={setFilters}
            totalCount={allAlerts.length}
            filteredCount={filtered.length}
          />
          {/* pass filtered alerts so feed is driven by the same data */}
          <AlertFeed externalAlerts={filtered} />
        </div>
      </div>
    </>
  );
}

const CSS = `
.ap-root {
  padding: clamp(16px, 2vw, 28px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}
.ap-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
.ap-header-left { display: flex; flex-direction: column; gap: 4px; }
.ap-title {
  font-family: var(--font-sans);
  font-size: clamp(22px, 2vw, 28px); font-weight: 700;
  color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.ap-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase; color: var(--text-soft); margin: 0;
}
.ap-header-pills { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.ap-pill {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-muted); padding: 3px 9px;
  border: 1px solid var(--border-subtle); border-radius: 2px;
}
.ap-pill-live {
  color: var(--accent); border-color: rgba(0,212,232,0.25);
  background: rgba(0,212,232,0.04);
  display: flex; align-items: center; gap: 5px;
}
.ap-pill-warn {
  color: var(--warn) !important; border-color: rgba(212,134,10,0.25) !important;
  background: rgba(212,134,10,0.04) !important;
}
.ap-live-dot {
  width: 5px; height: 5px; border-radius: 50%; background: currentColor;
  animation: apPulse 1.4s ease-in-out infinite; flex-shrink: 0;
}
@keyframes apPulse { 0%,100%{opacity:1;transform:scale(1)} 50%{opacity:0.3;transform:scale(0.7)} }

/* error banner */
.ap-error-banner {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--danger); background: rgba(224,60,82,0.06);
  border: 1px solid rgba(224,60,82,0.2); border-radius: 2px;
  padding: 9px 14px; letter-spacing: 0.04em;
}

/* viz sub-nav strip */
.ap-viz-nav {
  display: flex; align-items: center; gap: 2px;
  border-bottom: 1px solid var(--border-subtle);
}
.ap-viz-nav-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-soft);
  padding: 0 12px 8px 0; border-right: 1px solid var(--border-subtle); margin-right: 6px;
}
.ap-viz-link {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.12em; text-transform: uppercase;
  color: var(--text-muted); text-decoration: none;
  padding: 8px 14px;
  border-bottom: 2px solid transparent; margin-bottom: -1px;
  transition: color 0.15s, border-color 0.15s;
}
.ap-viz-link:hover { color: var(--text-body); }
.ap-viz-link-active { color: var(--accent) !important; border-bottom-color: var(--accent) !important; }

/* viz panel */
.ap-subpage {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  overflow: hidden; animation: apFadeIn 0.2s ease both;
}
@keyframes apFadeIn { from{opacity:0;transform:translateY(4px)} to{opacity:1;transform:translateY(0)} }
.ap-subpage .atl-root,
.ap-subpage .tm-root,
.ap-subpage .tag-root { border: none; border-radius: 0; }

/* top row */
.ap-top-row {
  display: grid; grid-template-columns: 320px 1fr; gap: 16px; align-items: start;
}
.ap-model-col, .ap-chart-col { min-width: 0; }
.ap-feed-section { display: flex; flex-direction: column; gap: 8px; }

@media (max-width: 1024px) { .ap-top-row { grid-template-columns: 1fr; } }
@media (max-width: 640px) {
  .ap-root { padding: 14px; gap: 12px; }
  .ap-header { flex-direction: column; }
}
`;
