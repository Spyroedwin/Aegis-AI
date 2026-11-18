// src/pages/CvesPage.tsx
import { useEffect, useMemo, useState } from "react";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { useRole } from "../hooks/useRole";
import { getCVEs, patchCVE } from "../api/cves";
import type { CVE, CVESeverity } from "../types/cve";

// ── Mock data ──────────────────────────────────────────────────────────────
const MOCK_CVES: CVE[] = [
  {
    cve_id: "CVE-2024-3094",
    severity: "critical",
    component: "xz-utils",
    current_version: "5.6.0",
    fix_version: "5.6.1",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-6387",
    severity: "critical",
    component: "openssh",
    current_version: "9.7p1",
    fix_version: "9.8p1",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-4577",
    severity: "critical",
    component: "php",
    current_version: "8.1.27",
    fix_version: "8.1.29",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-1086",
    severity: "high",
    component: "linux-kernel",
    current_version: "6.6.14",
    fix_version: "6.6.15",
    patchable: false,
  },
  {
    cve_id: "CVE-2024-2961",
    severity: "high",
    component: "glibc",
    current_version: "2.38",
    fix_version: "2.39",
    patchable: false,
  },
  {
    cve_id: "CVE-2024-5535",
    severity: "high",
    component: "openssl",
    current_version: "3.0.13",
    fix_version: "3.0.14",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-7347",
    severity: "high",
    component: "nginx",
    current_version: "1.26.1",
    fix_version: "1.26.2",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-6960",
    severity: "medium",
    component: "python3",
    current_version: "3.11.8",
    fix_version: "3.11.9",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-3651",
    severity: "medium",
    component: "idna",
    current_version: "3.6",
    fix_version: "3.7",
    patchable: true,
  },
  {
    cve_id: "CVE-2024-0232",
    severity: "medium",
    component: "sqlite3",
    current_version: "3.45.0",
    fix_version: "3.45.1",
    patchable: false,
  },
  {
    cve_id: "CVE-2023-6246",
    severity: "low",
    component: "glibc",
    current_version: "2.38",
    fix_version: "2.39",
    patchable: false,
  },
  {
    cve_id: "CVE-2024-2004",
    severity: "low",
    component: "curl",
    current_version: "8.6.0",
    fix_version: "8.7.0",
    patchable: true,
  },
];

// ── Config ─────────────────────────────────────────────────────────────────
const SEV_CFG: Record<
  CVESeverity,
  { color: string; bg: string; order: number }
> = {
  critical: { color: "var(--danger)", bg: "rgba(224,60,82,0.1)", order: 0 },
  high: { color: "var(--warn)", bg: "rgba(212,134,10,0.1)", order: 1 },
  medium: { color: "var(--warn)", bg: "rgba(212,134,10,0.1)", order: 2 },
  low: { color: "var(--text-muted)", bg: "rgba(74,90,122,0.1)", order: 3 },
};

const SEV_FILTERS: (CVESeverity | "all")[] = [
  "all",
  "critical",
  "high",
  "medium",
  "low",
];

// ── Patch status tracker ───────────────────────────────────────────────────
type PatchState = "idle" | "patching" | "done" | "failed";

// ── CVE row ────────────────────────────────────────────────────────────────
function CVERow({
  cve,
  canPatch,
  patchState,
  patchMsg,
  onPatch,
}: {
  cve: CVE;
  canPatch: boolean;
  patchState: PatchState;
  patchMsg?: string;
  onPatch: (id: string) => void;
}) {
  const sev = SEV_CFG[cve.severity];

  return (
    <div className="cv-row">
      <div className="cv-sev-bar" style={{ background: sev.color }} />

      <div className="cv-row-body">
        <div className="cv-row-top">
          <span
            className="cv-sev-badge"
            style={{
              color: sev.color,
              background: sev.bg,
              borderColor: `${sev.color}33`,
            }}
          >
            {cve.severity}
          </span>
          <span className="cv-id">{cve.cve_id}</span>
          <span className="cv-component">{cve.component}</span>
        </div>
        <div className="cv-row-meta">
          <span className="cv-ver">
            <span className="cv-ver-label">current</span>
            <span className="cv-ver-val">{cve.current_version}</span>
          </span>
          <span className="cv-arrow">→</span>
          <span className="cv-ver">
            <span className="cv-ver-label">fix</span>
            <span className="cv-ver-val" style={{ color: "var(--accent)" }}>
              {cve.fix_version}
            </span>
          </span>

          {cve.patchable ? (
            <span className="cv-patchable">✓ patchable</span>
          ) : (
            <span className="cv-not-patchable">⚠ manual update required</span>
          )}
        </div>
      </div>

      <div className="cv-action">
        {canPatch && cve.patchable && patchState === "idle" && (
          <button className="cv-patch-btn" onClick={() => onPatch(cve.cve_id)}>
            ⬆ Patch
          </button>
        )}
        {patchState === "patching" && (
          <span className="cv-patch-state cv-patching">
            <span className="cv-spinner" /> Patching…
          </span>
        )}
        {patchState === "done" && (
          <span className="cv-patch-state cv-done">✓ Patched</span>
        )}
        {patchState === "failed" && (
          <span className="cv-patch-state cv-failed">✕ Failed</span>
        )}
        {patchMsg && (patchState === "failed" || patchState === "done") && (
          <span
            className="cv-patch-state"
            style={{ display: "block", fontSize: 11, maxWidth: 420, opacity: 0.85, wordBreak: "break-word" }}
          >
            {patchMsg}
          </span>
        )}
        {!cve.patchable && patchState === "idle" && (
          <span className="cv-manual">Manual</span>
        )}
      </div>
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────
export function CvesPage() {
  const { isAdmin } = useRole();
  const [sevFilter, setSevFilter] = useState<CVESeverity | "all">("all");
  const [patchFilter, setPatchFilter] = useState<"all" | "patchable">("all");
  const [patchMsgs, setPatchMsgs] = useState<Record<string, string>>({});
  const [patchStates, setPatchStates] = useState<Record<string, PatchState>>(
    {},
  );

  const [cves, setCves] = useState<CVE[]>(IS_MOCK_AUTH ? MOCK_CVES : []);
  const [loadErr, setLoadErr] = useState<string | null>(null);

  useEffect(() => {
    if (IS_MOCK_AUTH) return;
    const load = () =>
      getCVEs()
        .then((res) => setCves(res.data))
        .catch((err) =>
          setLoadErr(
            err instanceof Error ? err.message : "Failed to load CVEs",
          ),
        );
    load();
    const t = setInterval(load, 30_000);
    return () => clearInterval(t);
  }, []);

  const filtered = useMemo(() => {
    return [...cves]
      .filter((c) => sevFilter === "all" || c.severity === sevFilter)
      .filter((c) => patchFilter === "all" || c.patchable)
      .sort((a, b) => SEV_CFG[a.severity].order - SEV_CFG[b.severity].order);
  }, [cves, sevFilter, patchFilter]);

  async function handlePatch(cveId: string) {
    setPatchStates((p) => ({ ...p, [cveId]: "patching" }));
    if (!IS_MOCK_AUTH) {
      try {
        const res = await patchCVE(cveId);
        setPatchStates((p) => ({ ...p, [cveId]: res.status as PatchState }));
        setPatchMsgs((m) => ({
          ...m,
          [cveId]: [res.message, res.manual_command ? `Run manually: ${res.manual_command}` : ""]
            .filter(Boolean)
            .join("  |  "),
        }));
      } catch (e) {
        setPatchStates((p) => ({ ...p, [cveId]: "failed" }));
        setPatchMsgs((m) => ({ ...m, [cveId]: e instanceof Error ? e.message : "Request failed" }));
      }
      return;
    }
    // mock: simulate patching delay
    setTimeout(() => {
      setPatchStates((p) => ({ ...p, [cveId]: "done" }));
    }, 1800);
  }

  // stats
  const counts = useMemo(
    () => ({
      critical: cves.filter((c) => c.severity === "critical").length,
      high: cves.filter((c) => c.severity === "high").length,
      medium: cves.filter((c) => c.severity === "medium").length,
      low: cves.filter((c) => c.severity === "low").length,
      patchable: cves.filter((c) => c.patchable).length,
    }),
    [cves],
  );

  return (
    <>
      <style>{CSS}</style>
      <div className="cv-root">
        {loadErr && <div className="cv-error-banner">⚠ {loadErr}</div>}
        {/* header */}
        <div className="cv-header">
          <div>
            <h1 className="cv-title">CVEs</h1>
            <p className="cv-sub">Vulnerability scanner · Trivy · cached 6hr</p>
          </div>
          {isAdmin && (
            <span className="cv-admin-badge">
              ⚙ Admin · patch controls enabled
            </span>
          )}
        </div>

        {/* stats */}
        <div className="cv-stats">
          {(["critical", "high", "medium", "low"] as CVESeverity[]).map(
            (sev) => (
              <div key={sev} className="cv-stat">
                <span
                  className="cv-stat-val"
                  style={{ color: SEV_CFG[sev].color }}
                >
                  {counts[sev]}
                </span>
                <span className="cv-stat-label">{sev}</span>
              </div>
            ),
          )}
          <div className="cv-stats-div" />
          <div className="cv-stat">
            <span className="cv-stat-val" style={{ color: "var(--accent)" }}>
              {counts.patchable}
            </span>
            <span className="cv-stat-label">patchable</span>
          </div>
          <div className="cv-stat">
            <span className="cv-stat-val" style={{ color: "var(--text-head)" }}>
              {cves.length}
            </span>
            <span className="cv-stat-label">total</span>
          </div>
        </div>

        {/* filters */}
        <div className="cv-filters">
          <div className="cv-filter-group">
            {SEV_FILTERS.map((s) => {
              const cfg = s !== "all" ? SEV_CFG[s] : null;
              return (
                <button
                  key={s}
                  className={`cv-pill ${sevFilter === s ? "cv-pill-active" : ""}`}
                  style={
                    sevFilter === s && cfg
                      ? {
                          color: cfg.color,
                          borderColor: `${cfg.color}44`,
                          background: cfg.bg,
                        }
                      : {}
                  }
                  onClick={() => setSevFilter(s)}
                >
                  {cfg && (
                    <span
                      className="cv-pill-dot"
                      style={{ background: cfg.color }}
                    />
                  )}
                  {s === "all" ? "All" : s}
                </button>
              );
            })}
          </div>
          <button
            className={`cv-pill ${patchFilter === "patchable" ? "cv-pill-active" : ""}`}
            style={
              patchFilter === "patchable"
                ? {
                    color: "var(--accent)",
                    borderColor: "rgba(0,212,232,0.4)",
                    background: "rgba(0,212,232,0.08)",
                  }
                : {}
            }
            onClick={() =>
              setPatchFilter((p) => (p === "all" ? "patchable" : "all"))
            }
          >
            ✓ Patchable only
          </button>
          <span className="cv-count">
            {filtered.length} / {cves.length}
          </span>
        </div>

        {/* list */}
        <div className="cv-list">
          {filtered.map((cve) => (
            <CVERow
              key={cve.cve_id}
              cve={cve}
              canPatch={isAdmin}
              patchState={patchStates[cve.cve_id] ?? "idle"}
              patchMsg={patchMsgs[cve.cve_id]}
              onPatch={handlePatch}
            />
          ))}
        </div>
      </div>
    </>
  );
}

const CSS = `
.cv-error-banner { font-family:var(--font-mono); font-size:12px; color:var(--danger); background:rgba(224,60,82,0.06); border:1px solid rgba(224,60,82,0.2); border-radius:2px; padding:9px 14px; letter-spacing:0.04em; }
.cv-root {
  padding: clamp(16px, 2vw, 28px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}
.cv-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
.cv-title {
  font-family: var(--font-sans); font-size: clamp(22px, 2vw, 28px);
  font-weight: 700; color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.cv-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}
.cv-admin-badge {
  font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--danger); border: 1px solid rgba(224,60,82,0.25);
  background: rgba(224,60,82,0.06); padding: 4px 10px; border-radius: 2px;
}

/* stats */
.cv-stats {
  display: flex; align-items: stretch; flex-wrap: wrap;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.cv-stat {
  flex: 1; min-width: 80px; padding: 14px 20px;
  display: flex; flex-direction: column; align-items: center; gap: 4px;
}
.cv-stat-val {
  font-family: var(--font-sans); font-size: 26px; font-weight: 700; line-height: 1;
}
.cv-stat-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
}
.cv-stats-div { width: 1px; background: var(--border-subtle); flex-shrink: 0; align-self: stretch; }

/* filters */
.cv-filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.cv-filter-group { display: flex; align-items: center; gap: 4px; }
.cv-pill {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 4px 10px; border-radius: 2px; border: 1px solid var(--border-subtle);
  background: none; color: var(--text-muted); cursor: pointer;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.cv-pill:hover { color: var(--text-head); border-color: var(--text-soft); }
.cv-pill-dot { width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }
.cv-count {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-soft); margin-left: auto;
}

/* list */
.cv-list { display: flex; flex-direction: column; gap: 6px; }
.cv-row {
  display: flex; align-items: stretch;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  overflow: hidden; transition: border-color 0.15s, background 0.15s;
  animation: cvSlide 0.18s ease both;
}
@keyframes cvSlide { from{opacity:0;transform:translateY(-3px)} to{opacity:1;transform:translateY(0)} }
.cv-row:hover { background: var(--bg-raised); border-color: var(--text-soft); }
.cv-sev-bar { width: 3px; flex-shrink: 0; }
.cv-row-body { flex: 1; padding: 11px 14px; display: flex; flex-direction: column; gap: 7px; min-width: 0; }
.cv-row-top { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.cv-sev-badge {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.cv-id {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700; color: var(--text-head);
}
.cv-component {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-muted);
}
.cv-row-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.cv-ver { display: flex; align-items: center; gap: 5px; }
.cv-ver-label {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); letter-spacing: 0.08em;
}
.cv-ver-val {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-muted); font-weight: 700;
}
.cv-arrow { color: var(--border-subtle); font-size: 14px; }
.cv-patchable {
  font-family: var(--font-mono); font-size: 14px; color: var(--accent); letter-spacing: 0.08em;
}
.cv-not-patchable {
  font-family: var(--font-mono); font-size: 14px; color: var(--warn); letter-spacing: 0.08em;
}

/* action */
.cv-action {
  display: flex; align-items: center; justify-content: center;
  padding: 0 16px; flex-shrink: 0; min-width: 100px;
}
.cv-patch-btn {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 6px 14px; border-radius: 2px; cursor: pointer;
  color: var(--accent); border: 1px solid rgba(0,212,232,0.3);
  background: rgba(0,212,232,0.07);
  transition: background 0.15s, box-shadow 0.15s;
}
.cv-patch-btn:hover { background: rgba(0,212,232,0.14); box-shadow: 0 0 12px rgba(0,212,232,0.2); }
.cv-patch-state {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.08em;
}
.cv-patching { color: var(--warn); }
.cv-done     { color: var(--accent); }
.cv-failed   { color: var(--danger); }
.cv-spinner {
  width: 10px; height: 10px; border-radius: 50%;
  border: 2px solid rgba(212,134,10,0.2); border-top-color: var(--warn);
  animation: cvSpin 0.7s linear infinite; flex-shrink: 0;
}
@keyframes cvSpin { to { transform: rotate(360deg); } }
.cv-manual {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); letter-spacing: 0.08em;
}
`;
