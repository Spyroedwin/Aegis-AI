// src/components/alerts/AlertFilterPanel.tsx
// Non-component types/constants moved to ./alertFilters.ts
// to satisfy eslint(react-refresh/only-export-components)
import type { AlertType } from "../../types/alert";
import type { AlertFilters } from "./alertFilters";

export type { AlertFilters };
export { DEFAULT_FILTERS } from "./alertFilters";

const SEVERITIES = [
  { value: "all" as const, label: "All", color: "var(--text-dim)" },
  { value: "critical" as const, label: "Critical", color: "var(--danger)" },
  { value: "high" as const, label: "High", color: "var(--warn)" },
  { value: "medium" as const, label: "Medium", color: "var(--warn)" },
  { value: "low" as const, label: "Low", color: "var(--text-dim)" },
];

const TYPES: { value: AlertType | "all"; label: string }[] = [
  { value: "all", label: "All types" },
  { value: "dos", label: "DoS" },
  { value: "brute_force", label: "Brute Force" },
  { value: "port_scan", label: "Port Scan" },
  { value: "c2", label: "C2" },
  { value: "malware", label: "Malware" },
  { value: "insider", label: "Insider" },
  { value: "honeypot", label: "Honeypot" },
  { value: "anomaly", label: "Anomaly" },
  { value: "hitl_pending", label: "HITL" },
];

interface AlertFilterPanelProps {
  filters: AlertFilters;
  onChange: (f: AlertFilters) => void;
  totalCount: number;
  filteredCount: number;
}

export function AlertFilterPanel({
  filters,
  onChange,
  totalCount,
  filteredCount,
}: AlertFilterPanelProps) {
  function set<K extends keyof AlertFilters>(key: K, val: AlertFilters[K]) {
    onChange({ ...filters, [key]: val });
  }

  const isFiltered =
    filters.severity !== "all" ||
    filters.type !== "all" ||
    filters.search !== "";

  return (
    <>
      <style>{CSS}</style>
      <div className="afp-root">
        <div className="afp-search-wrap">
          <svg
            className="afp-search-icon"
            width="12"
            height="12"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
          <input
            className="afp-search"
            value={filters.search}
            onChange={(e) => set("search", e.target.value)}
            placeholder="Search IP, rule, tactic…"
            spellCheck={false}
          />
          {filters.search && (
            <button
              className="afp-clear-search"
              onClick={() => set("search", "")}
            >
              ✕
            </button>
          )}
        </div>

        <div className="afp-group">
          {SEVERITIES.map((s) => (
            <button
              key={s.value}
              className={`afp-pill ${filters.severity === s.value ? "afp-pill-active" : ""}`}
              style={
                filters.severity === s.value
                  ? {
                      color: s.color,
                      borderColor: `${s.color}44`,
                      background: `${s.color}12`,
                    }
                  : {}
              }
              onClick={() => set("severity", s.value)}
            >
              {s.value !== "all" && (
                <span
                  className="afp-pill-dot"
                  style={{ background: s.color }}
                />
              )}
              {s.label}
            </button>
          ))}
        </div>

        <div className="afp-right">
          <select
            className="afp-select"
            value={filters.type}
            onChange={(e) => set("type", e.target.value as AlertType | "all")}
          >
            {TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>

          <span className="afp-count">
            {isFiltered ? (
              <>
                <span className="afp-count-num">{filteredCount}</span> /{" "}
                {totalCount}
              </>
            ) : (
              <>
                <span className="afp-count-num">{totalCount}</span> alerts
              </>
            )}
          </span>

          {isFiltered && (
            <button
              className="afp-reset"
              onClick={() =>
                onChange({ severity: "all", type: "all", search: "" })
              }
            >
              ✕ reset
            </button>
          )}
        </div>
      </div>
    </>
  );
}

const CSS = `
.afp-root { display:flex; align-items:center; gap:10px; flex-wrap:wrap; padding:10px 14px; background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; }
.afp-search-wrap { display:flex; align-items:center; gap:7px; background:rgba(0,212,232,0.03); border:1px solid var(--border-subtle); border-radius:2px; padding:0 10px; min-width:180px; flex:1; max-width:260px; transition:border-color 0.2s; }
.afp-search-wrap:focus-within { border-color:rgba(0,212,232,0.35); }
.afp-search-icon { color:var(--text-soft); flex-shrink:0; }
.afp-search { flex:1; background:none; border:none; outline:none; font-family:var(--font-mono); font-size:12px; color:var(--text-head); caret-color:var(--accent); padding:8px 0; letter-spacing:0.03em; }
.afp-search::placeholder { color:var(--text-muted); }
.afp-clear-search { background:none; border:none; color:var(--text-soft); font-size:11px; cursor:pointer; padding:2px; transition:color 0.15s; flex-shrink:0; }
.afp-clear-search:hover { color:var(--danger); }
.afp-group { display:flex; align-items:center; gap:4px; flex-wrap:wrap; }
.afp-pill { display:flex; align-items:center; gap:5px; font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.1em; text-transform:uppercase; padding:4px 9px; border-radius:2px; border:1px solid var(--border-subtle); background:none; color:var(--text-muted); cursor:pointer; transition:color 0.15s,border-color 0.15s,background 0.15s; }
.afp-pill:hover { color:var(--text-head); border-color:var(--border-strong); }
.afp-pill-active { font-weight:700; }
.afp-pill-dot { width:5px; height:5px; border-radius:50%; flex-shrink:0; }
.afp-right { display:flex; align-items:center; gap:8px; margin-left:auto; }
.afp-select { background:var(--bg-surface); border:1px solid var(--border-subtle); border-radius:2px; font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; color:var(--text-muted); padding:5px 8px; cursor:pointer; outline:none; transition:border-color 0.15s,color 0.15s; }
.afp-select:focus { border-color:rgba(0,212,232,0.35); color:var(--text-head); }
.afp-count { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); white-space:nowrap; }
.afp-count-num { color:var(--text-body); font-weight:700; }
.afp-reset { font-family:var(--font-mono); font-size:11px; font-weight:700; letter-spacing:0.1em; text-transform:uppercase; color:var(--danger); background:rgba(224,60,82,0.06); border:1px solid rgba(224,60,82,0.2); border-radius:2px; padding:4px 9px; cursor:pointer; transition:background 0.15s; }
.afp-reset:hover { background:rgba(224,60,82,0.12); }
`;
