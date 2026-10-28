// src/pages/IncidentsPage.tsx
import { useEffect, useState, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { getIncidents } from "../api/incidents";
import type {
  Incident,
  IncidentStatus,
  IncidentSeverity,
} from "../types/incident";
import { useAegisChat } from "../context/AegisChatContext";

// ── Mock data ───────────────────────────────────────────────────────────────
const MOCK_TITLES = [
  "Cobalt Strike C2 Beacon — 203.0.113.47",
  "SSH Brute Force Campaign from 192.168.1.0/24",
  "Port Scan Sweep — Internal Pivot Detected",
  "Malware Dropper via Honeypot Capture",
  "Insider Privilege Escalation — svc_backup",
  "DoS Flood — 172.16.0.33 → DNS Server",
  "Anomalous Outbound Traffic — 10.0.0.87",
  "OpenCanary SMB Hit — Possible Lateral Move",
  "XGBoost High-Conf C2 Classification",
  "Wazuh Rule 5710 — Multiple Auth Failures",
  "Recon Sweep Detected — Stage 1 ATT&CK",
  "Cuckoo IOC Match — Dropped PE32 Binary",
];

function generateMockIncidents(): Incident[] {
  const statuses: IncidentStatus[] = [
    "open",
    "open",
    "investigating",
    "investigating",
    "resolved",
  ];
  const severities: IncidentSeverity[] = [
    "critical",
    "high",
    "high",
    "medium",
    "low",
  ];
  return MOCK_TITLES.map((title, i) => ({
    id: String(i + 1),
    title,
    status: statuses[i % statuses.length],
    severity: severities[i % severities.length],
    alert_ids: Array.from(
      { length: Math.floor(Math.random() * 8) + 1 },
      (_, j) => String(j + 1),
    ),
    created_at: new Date(
      Date.now() - i * 1000 * 60 * (18 + i * 7),
    ).toISOString(),
  }));
}

// ── Config ──────────────────────────────────────────────────────────────────
const STATUS_CFG: Record<
  IncidentStatus,
  { label: string; color: string; bg: string }
> = {
  open: { label: "Open", color: "var(--danger)", bg: "rgba(224,60,82,0.1)" },
  investigating: {
    label: "Investigating",
    color: "var(--warn)",
    bg: "rgba(212,134,10,0.1)",
  },
  resolved: { label: "Resolved", color: "var(--text-muted)", bg: "rgba(74,90,122,0.1)" },
};

const SEV_CFG: Record<IncidentSeverity, { color: string; bg: string }> = {
  critical: { color: "var(--danger)", bg: "rgba(224,60,82,0.08)" },
  high: { color: "var(--warn)", bg: "rgba(212,134,10,0.08)" },
  medium: { color: "var(--warn)", bg: "rgba(212,134,10,0.08)" },
  low: { color: "var(--text-muted)", bg: "rgba(74,90,122,0.08)" },
};

const STATUS_FILTERS: { value: IncidentStatus | "all"; label: string }[] = [
  { value: "all", label: "All" },
  { value: "open", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "resolved", label: "Resolved" },
];

function fmtDate(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function fmtRelative(iso: string) {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// ── Stat card ───────────────────────────────────────────────────────────────
function StatCard({
  label,
  value,
  color,
}: {
  label: string;
  value: number;
  color: string;
}) {
  return (
    <div className="inc-stat">
      <span className="inc-stat-val" style={{ color }}>
        {value}
      </span>
      <span className="inc-stat-label">{label}</span>
    </div>
  );
}

// ── Single row ──────────────────────────────────────────────────────────────
function IncidentRow({
  incident,
  onOpen,
}: {
  incident: Incident;
  onOpen: (id: string) => void;
}) {
  const status = STATUS_CFG[incident.status];
  const sev = SEV_CFG[incident.severity];
  return (
    <div className="inc-row" onClick={() => onOpen(String(incident.id))}>
      <div className="inc-sev-bar" style={{ background: sev.color }} />
      <div className="inc-row-body">
        <div className="inc-row-top">
          <span
            className="inc-sev-badge"
            style={{
              color: sev.color,
              background: sev.bg,
              borderColor: `${sev.color}33`,
            }}
          >
            {incident.severity}
          </span>
          <span className="inc-title">{incident.title}</span>
        </div>
        <div className="inc-row-meta">
          <span
            className="inc-status"
            style={{
              color: status.color,
              background: status.bg,
              borderColor: `${status.color}33`,
            }}
          >
            <span
              className="inc-status-dot"
              style={{ background: status.color }}
            />
            {status.label}
          </span>
          <span className="inc-alert-count">
            <svg
              width="10"
              height="10"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
              <path d="M13.73 21a2 2 0 0 1-3.46 0" />
            </svg>
            {incident.alert_ids.length} alert
            {incident.alert_ids.length !== 1 ? "s" : ""}
          </span>
          <span className="inc-id">{String(incident.id).slice(0, 8)}…</span>
          <span className="inc-time" title={fmtDate(incident.created_at)}>
            {fmtRelative(incident.created_at)}
          </span>
        </div>
      </div>
      <div className="inc-arrow">
        <svg
          width="13"
          height="13"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <polyline points="9 18 15 12 9 6" />
        </svg>
      </div>
    </div>
  );
}

// ── Main page ───────────────────────────────────────────────────────────────
export function IncidentsPage() {
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<Incident[]>(() =>
    IS_MOCK_AUTH ? generateMockIncidents() : [],
  );
  const [loading, setLoading] = useState(!IS_MOCK_AUTH);
  const [fetchErr, setFetchErr] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "all">(
    "all",
  );
  const [search, setSearch] = useState("");
  const { setPageSnapshot } = useAegisChat();

  // Push live incident data into AEGIS-AI context whenever incidents change
  useEffect(() => {
    setPageSnapshot({ pageName: "Incidents", incidents });
  }, [incidents]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (IS_MOCK_AUTH) return; // initialized via useState lazy init above
    const load = () =>
      getIncidents({ limit: 100 })
        .then((res) => setIncidents(res.data))
        .catch((err) =>
          setFetchErr(err instanceof Error ? err.message : "Failed to load"),
        )
        .finally(() => setLoading(false));
    load();
    const t = setInterval(load, 15_000);
    return () => clearInterval(t);
  }, []);

  const filtered = useMemo(
    () =>
      incidents.filter((inc) => {
        if (statusFilter !== "all" && inc.status !== statusFilter) return false;
        if (search) {
          const q = search.toLowerCase();
          if (
            !inc.title.toLowerCase().includes(q) &&
            !String(inc.id).includes(q)
          )
            return false;
        }
        return true;
      }),
    [incidents, statusFilter, search],
  );

  const open = incidents.filter((i) => i.status === "open").length;
  const investigating = incidents.filter(
    (i) => i.status === "investigating",
  ).length;
  const resolved = incidents.filter((i) => i.status === "resolved").length;
  const critical = incidents.filter((i) => i.severity === "critical").length;

  return (
    <>
      <style>{CSS}</style>
      <div className="inc-root">
        <div className="inc-header">
          <div>
            <h1 className="inc-page-title">Incidents</h1>
            <p className="inc-page-sub">
              Correlated incident records · click to open forensics
            </p>
          </div>
          <div className="inc-header-right">
            {!IS_MOCK_AUTH && !loading && (
              <span className="inc-live-badge">
                <span className="inc-live-dot" />
                Live
              </span>
            )}
          </div>
        </div>

        {fetchErr && <div className="inc-error-banner">⚠ {fetchErr}</div>}

        <div className="inc-stats">
          <StatCard label="Open" value={open} color="var(--danger)" />
          <div className="inc-stats-divider" />
          <StatCard
            label="Investigating"
            value={investigating}
            color="var(--warn)"
          />
          <div className="inc-stats-divider" />
          <StatCard label="Resolved" value={resolved} color="var(--text-muted)" />
          <div className="inc-stats-divider" />
          <StatCard label="Critical" value={critical} color="var(--danger)" />
          <div className="inc-stats-divider" />
          <StatCard label="Total" value={incidents.length} color="var(--text-head)" />
        </div>

        <div className="inc-filters">
          <div className="inc-search-wrap">
            <svg
              width="11"
              height="11"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              style={{ color: "var(--text-soft)", flexShrink: 0 }}
            >
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              className="inc-search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title or ID…"
              spellCheck={false}
            />
            {search && (
              <button
                className="inc-search-clear"
                onClick={() => setSearch("")}
              >
                ✕
              </button>
            )}
          </div>
          <div className="inc-status-filters">
            {STATUS_FILTERS.map((f) => {
              const cfg = f.value !== "all" ? STATUS_CFG[f.value] : null;
              return (
                <button
                  key={f.value}
                  className={`inc-filter-pill ${statusFilter === f.value ? "inc-filter-active" : ""}`}
                  style={
                    statusFilter === f.value && cfg
                      ? {
                          color: cfg.color,
                          borderColor: `${cfg.color}44`,
                          background: cfg.bg,
                        }
                      : {}
                  }
                  onClick={() => setStatusFilter(f.value)}
                >
                  {cfg && (
                    <span
                      className="inc-filter-dot"
                      style={{ background: cfg.color }}
                    />
                  )}
                  {f.label}
                </button>
              );
            })}
          </div>
          <span className="inc-result-count">
            {filtered.length} / {incidents.length}
          </span>
        </div>

        {loading ? (
          <div className="inc-empty">
            <span className="inc-spinner" />
            Loading incidents…
          </div>
        ) : filtered.length === 0 ? (
          <div className="inc-empty">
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
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
              <line x1="12" y1="9" x2="12" y2="13" />
              <line x1="12" y1="17" x2="12.01" y2="17" />
            </svg>
            No incidents match your filters
          </div>
        ) : (
          <div className="inc-list">
            {filtered.map((inc) => (
              <IncidentRow
                key={inc.id}
                incident={inc}
                onOpen={(id) => navigate(`/forensics/${id}`)}
              />
            ))}
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
.inc-root { padding:clamp(16px,2vw,28px); background:var(--bg-base); min-height:100%; display:flex; flex-direction:column; gap:16px; box-sizing:border-box; }
.inc-header { display:flex; align-items:flex-start; justify-content:space-between; flex-wrap:wrap; gap:10px; }
.inc-header-right { display:flex; align-items:center; }
.inc-page-title { font-family:'Syne',sans-serif; font-size:clamp(22px,2vw,28px); font-weight:700; color:var(--text-head); margin:0; letter-spacing:-0.02em; }
.inc-page-sub { font-family:var(--font-mono); font-size:12px; letter-spacing:0.14em; text-transform:uppercase; color:var(--text-soft); margin:4px 0 0; }
.inc-live-badge { display:flex; align-items:center; gap:5px; font-family:var(--font-mono); font-size:11px; letter-spacing:0.1em; text-transform:uppercase; color:var(--accent); border:1px solid rgba(0,212,232,0.25); background:rgba(0,212,232,0.04); padding:3px 9px; border-radius:2px; }
.inc-live-dot { width:5px; height:5px; border-radius:50%; background:var(--accent); animation:incPulse 1.4s ease-in-out infinite; }
@keyframes incPulse { 0%,100%{opacity:1} 50%{opacity:0.3} }
.inc-error-banner { font-family:var(--font-mono); font-size:12px; color:var(--danger); background:rgba(224,60,82,0.06); border:1px solid rgba(224,60,82,0.2); border-radius:2px; padding:9px 14px; letter-spacing:0.04em; }
.inc-stats { display:flex; align-items:center; background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; overflow:hidden; }
.inc-stat { flex:1; padding:14px 20px; display:flex; flex-direction:column; gap:4px; align-items:center; }
.inc-stat-val { font-family:'Syne',sans-serif; font-size:26px; font-weight:700; line-height:1; }
.inc-stat-label { font-family:var(--font-mono); font-size:8.5px; letter-spacing:0.18em; text-transform:uppercase; color:var(--text-soft); }
.inc-stats-divider { width:1px; height:40px; background:var(--border-subtle); flex-shrink:0; }
.inc-filters { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
.inc-search-wrap { display:flex; align-items:center; gap:7px; background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; padding:0 10px; min-width:200px; flex:1; max-width:280px; transition:border-color 0.2s; }
.inc-search-wrap:focus-within { border-color:rgba(0,212,232,0.35); }
.inc-search { flex:1; background:none; border:none; outline:none; font-family:var(--font-mono); font-size:12px; color:var(--text-head); caret-color:var(--accent); padding:8px 0; }
.inc-search::placeholder { color:var(--text-soft); }
.inc-search-clear { background:none; border:none; color:var(--text-soft); font-size:11px; cursor:pointer; transition:color 0.15s; }
.inc-search-clear:hover { color:var(--danger); }
.inc-status-filters { display:flex; align-items:center; gap:4px; }
.inc-filter-pill { display:flex; align-items:center; gap:5px; font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.1em; text-transform:uppercase; padding:4px 10px; border-radius:2px; border:1px solid var(--border-subtle); background:none; color:var(--text-muted); cursor:pointer; transition:color 0.15s,border-color 0.15s,background 0.15s; }
.inc-filter-pill:hover { color:var(--text-head); border-color:var(--text-soft); }
.inc-filter-active { font-weight:700; }
.inc-filter-dot { width:5px; height:5px; border-radius:50%; flex-shrink:0; }
.inc-result-count { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); margin-left:auto; }
.inc-list { display:flex; flex-direction:column; gap:6px; }
.inc-row { display:flex; align-items:stretch; background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; cursor:pointer; overflow:hidden; transition:border-color 0.15s,background 0.15s; animation:incSlide 0.2s ease both; }
@keyframes incSlide { from{opacity:0;transform:translateY(-3px)} to{opacity:1;transform:translateY(0)} }
.inc-row:hover { background:var(--bg-raised); border-color:var(--text-soft); }
.inc-row:hover .inc-arrow { color:var(--accent); }
.inc-sev-bar { width:3px; flex-shrink:0; }
.inc-row-body { flex:1; padding:12px 14px; display:flex; flex-direction:column; gap:8px; min-width:0; }
.inc-row-top { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
.inc-sev-badge { font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; padding:2px 6px; border-radius:2px; border:1px solid; flex-shrink:0; }
.inc-title { font-family:var(--font-mono); font-size:11.5px; font-weight:700; color:var(--text-body); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.inc-row-meta { display:flex; align-items:center; gap:12px; flex-wrap:wrap; }
.inc-status { display:flex; align-items:center; gap:5px; font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.1em; text-transform:uppercase; padding:2px 7px; border-radius:2px; border:1px solid; flex-shrink:0; }
.inc-status-dot { width:5px; height:5px; border-radius:50%; flex-shrink:0; }
.inc-alert-count { display:flex; align-items:center; gap:4px; font-family:var(--font-mono); font-size:11px; color:var(--text-muted); letter-spacing:0.06em; }
.inc-id { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); }
.inc-time { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); margin-left:auto; }
.inc-arrow { display:flex; align-items:center; justify-content:center; padding:0 14px; color:var(--text-soft); flex-shrink:0; transition:color 0.15s; }
.inc-empty { display:flex; flex-direction:column; align-items:center; gap:16px; padding:60px 20px; font-family:var(--font-mono); font-size:11px; color:var(--text-soft); letter-spacing:0.06em; }
.inc-spinner { width:14px; height:14px; border:2px solid var(--border-subtle); border-top-color:var(--accent); border-radius:50%; animation:incSpin 0.8s linear infinite; }
@keyframes incSpin { to{transform:rotate(360deg)} }
@media (max-width:768px) { .inc-stats{flex-wrap:wrap} .inc-stat{min-width:80px} .inc-stats-divider{display:none} .inc-title{font-size:12px} .inc-time{display:none} }
`;
