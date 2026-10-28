// src/pages/ThreatIntelPage.tsx
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { IS_MOCK_AUTH } from "../api/mockAuth";

import type { ThreatIntelItem, IOCType, TISource } from "../types/threatIntel";

// ── Mock data ──────────────────────────────────────────────────────────────
const MOCK_IOCs: ThreatIntelItem[] = [
  {
    ioc: "185.220.101.47",
    ioc_type: "ip",
    source: "abuseipdb",
    threat_score: 97,
    tags: ["c2", "cobalt-strike", "tor-exit"],
    seen_in_alerts: [
      crypto.randomUUID(),
      crypto.randomUUID(),
      crypto.randomUUID(),
    ],
    fetched_at: new Date(Date.now() - 1000 * 60 * 12).toISOString(),
  },
  {
    ioc: "203.0.113.88",
    ioc_type: "ip",
    source: "abuseipdb",
    threat_score: 84,
    tags: ["scanner", "ssh-brute"],
    seen_in_alerts: [crypto.randomUUID(), crypto.randomUUID()],
    fetched_at: new Date(Date.now() - 1000 * 60 * 28).toISOString(),
  },
  {
    ioc: "185-220-101-47.nip.io",
    ioc_type: "domain",
    source: "virustotal",
    threat_score: 91,
    tags: ["c2", "dynamic-dns"],
    seen_in_alerts: [crypto.randomUUID()],
    fetched_at: new Date(Date.now() - 1000 * 60 * 45).toISOString(),
  },
  {
    ioc: "malware-cdn.ru",
    ioc_type: "domain",
    source: "virustotal",
    threat_score: 78,
    tags: ["malware", "dropper"],
    seen_in_alerts: [],
    fetched_at: new Date(Date.now() - 1000 * 60 * 90).toISOString(),
  },
  {
    ioc: "c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7",
    ioc_type: "hash",
    source: "virustotal",
    threat_score: 100,
    tags: ["cobalt-strike", "beacon", "pe32"],
    seen_in_alerts: [
      crypto.randomUUID(),
      crypto.randomUUID(),
      crypto.randomUUID(),
      crypto.randomUUID(),
    ],
    fetched_at: new Date(Date.now() - 1000 * 60 * 15).toISOString(),
  },
  {
    ioc: "d8e2f4a6b8c2d4e6f8a2b4c6d8e2f4a6",
    ioc_type: "hash",
    source: "virustotal",
    threat_score: 88,
    tags: ["dropper", "persistence"],
    seen_in_alerts: [crypto.randomUUID()],
    fetched_at: new Date(Date.now() - 1000 * 60 * 60).toISOString(),
  },
  {
    ioc: "45.33.32.156",
    ioc_type: "ip",
    source: "shodan",
    threat_score: 62,
    tags: ["open-port", "scanner"],
    seen_in_alerts: [],
    fetched_at: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
  },
  {
    ioc: "10.0.0.87",
    ioc_type: "ip",
    source: "abuseipdb",
    threat_score: 45,
    tags: ["anomaly", "internal"],
    seen_in_alerts: [crypto.randomUUID()],
    fetched_at: new Date(Date.now() - 1000 * 60 * 200).toISOString(),
  },
];

// ── Config ─────────────────────────────────────────────────────────────────
const IOC_CFG: Record<IOCType, { color: string; label: string }> = {
  ip: { color: "var(--danger)", label: "IP" },
  domain: { color: "var(--warn)", label: "DOMAIN" },
  hash: { color: "var(--info)", label: "HASH" },
};

const SOURCE_CFG: Record<TISource, { color: string; label: string }> = {
  virustotal: { color: "var(--accent)", label: "VirusTotal" },
  abuseipdb: { color: "var(--warn)", label: "AbuseIPDB" },
  shodan: { color: "var(--info)", label: "Shodan" },
};

function threatColor(score: number): string {
  if (score >= 80) return "var(--danger)";
  if (score >= 50) return "var(--warn)";
  return "var(--text-dim)";
}

function fmtRelative(iso: string) {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 60) return `${m}m ago`;
  return `${Math.floor(m / 60)}h ago`;
}

function truncHash(h: string) {
  return h.length > 20 ? `${h.slice(0, 10)}…${h.slice(-8)}` : h;
}

// ── IOC row ────────────────────────────────────────────────────────────────
function IOCRow({ item }: { item: ThreatIntelItem }) {
  const navigate = useNavigate();
  const iocCfg = IOC_CFG[item.ioc_type];
  const srcCfg = SOURCE_CFG[item.source];
  const score = item.threat_score;
  const scoreColor = threatColor(score);
  const isHash = item.ioc_type === "hash";

  return (
    <div className="ti-row">
      <div className="ti-score-col">
        <div
          className="ti-score-ring"
          style={{ borderColor: `${scoreColor}44` }}
        >
          <span className="ti-score-val" style={{ color: scoreColor }}>
            {score}
          </span>
        </div>
      </div>

      <div className="ti-row-body">
        <div className="ti-row-top">
          <span
            className="ti-ioc-type"
            style={{ color: iocCfg.color, borderColor: `${iocCfg.color}33` }}
          >
            {iocCfg.label}
          </span>
          <span className="ti-ioc-val">
            {isHash ? truncHash(item.ioc) : item.ioc}
          </span>
          <span
            className="ti-source"
            style={{ color: srcCfg.color, borderColor: `${srcCfg.color}25` }}
          >
            {srcCfg.label}
          </span>
        </div>

        <div className="ti-row-meta">
          {/* tags */}
          <div className="ti-tags">
            {item.tags.map((tag) => (
              <span key={tag} className="ti-tag">
                {tag}
              </span>
            ))}
          </div>

          {/* seen in alerts */}
          {item.seen_in_alerts.length > 0 && (
            <button
              className="ti-alerts-link"
              onClick={() => navigate("/alerts")}
              title="View in alert feed"
            >
              <svg
                width="9"
                height="9"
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
              {item.seen_in_alerts.length} alert
              {item.seen_in_alerts.length !== 1 ? "s" : ""}
            </button>
          )}

          <span className="ti-fetched">{fmtRelative(item.fetched_at)}</span>
        </div>
      </div>

      {/* threat bar */}
      <div className="ti-bar-col">
        <div className="ti-bar-track">
          <div
            className="ti-bar-fill"
            style={{
              height: `${score}%`,
              background: `linear-gradient(0deg, ${scoreColor}88, ${scoreColor})`,
            }}
          />
        </div>
      </div>
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────
export function ThreatIntelPage() {
  // GET /threat-intel not yet implemented in backend — always show mock data.
  // When ready: replace useState init with useEffect fetching GET /threat-intel
  const iocs = IS_MOCK_AUTH ? MOCK_IOCs : MOCK_IOCs;
  const [tiErr] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<IOCType | "all">("all");
  const [sourceFilter, setSourceFilter] = useState<TISource | "all">("all");
  const [search, setSearch] = useState("");

  const filtered = useMemo(() => {
    return [...iocs]
      .filter((i) => typeFilter === "all" || i.ioc_type === typeFilter)
      .filter((i) => sourceFilter === "all" || i.source === sourceFilter)
      .filter(
        (i) =>
          !search ||
          i.ioc.toLowerCase().includes(search.toLowerCase()) ||
          i.tags.some((t) => t.includes(search.toLowerCase())),
      )
      .sort((a, b) => b.threat_score - a.threat_score);
  }, [iocs, typeFilter, sourceFilter, search]);

  const highThreat = iocs.filter((i) => i.threat_score >= 80).length;
  const seenInAlerts = iocs.filter((i) => i.seen_in_alerts.length > 0).length;

  return (
    <>
      <style>{CSS}</style>
      <div className="ti-root">
        {tiErr && (
          <div className="ti-error-banner">⚠ {tiErr} — showing mock data</div>
        )}
        {/* header */}
        <div className="ti-header">
          <div>
            <h1 className="ti-title">Threat Intel</h1>
            <p className="ti-sub">
              IOC enrichment · VirusTotal · AbuseIPDB · Shodan · cached 1hr
            </p>
          </div>
          <div className="ti-header-pills">
            <span className="ti-pill-stat ti-pill-danger">
              <span className="ti-pill-dot" style={{ background: "var(--danger)" }} />
              {highThreat} high threat
            </span>
            <span className="ti-pill-stat">
              <span className="ti-pill-dot" style={{ background: "var(--warn)" }} />
              {seenInAlerts} seen in alerts
            </span>
          </div>
        </div>

        {/* stat strip */}
        <div className="ti-stats">
          {(["ip", "domain", "hash"] as IOCType[]).map((t) => {
            const cfg = IOC_CFG[t];
            const count = iocs.filter((i) => i.ioc_type === t).length;
            return (
              <div key={t} className="ti-stat">
                <span className="ti-stat-val" style={{ color: cfg.color }}>
                  {count}
                </span>
                <span className="ti-stat-label">{cfg.label}</span>
              </div>
            );
          })}
          <div className="ti-stats-div" />
          {(["virustotal", "abuseipdb", "shodan"] as TISource[]).map((s) => {
            const cfg = SOURCE_CFG[s];
            const count = iocs.filter((i) => i.source === s).length;
            return (
              <div key={s} className="ti-stat">
                <span className="ti-stat-val" style={{ color: cfg.color }}>
                  {count}
                </span>
                <span className="ti-stat-label">{cfg.label}</span>
              </div>
            );
          })}
          <div className="ti-stats-div" />
          <div className="ti-stat">
            <span className="ti-stat-val" style={{ color: "var(--text-head)" }}>
              {iocs.length}
            </span>
            <span className="ti-stat-label">total IOCs</span>
          </div>
        </div>

        {/* filters */}
        <div className="ti-filters">
          {/* search */}
          <div className="ti-search-wrap">
            <svg
              width="11"
              height="11"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--border-mid)"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              className="ti-search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IOC, tag…"
              spellCheck={false}
            />
            {search && (
              <button className="ti-search-clear" onClick={() => setSearch("")}>
                ✕
              </button>
            )}
          </div>

          {/* type filter */}
          <div className="ti-filter-group">
            {(["all", "ip", "domain", "hash"] as (IOCType | "all")[]).map(
              (t) => {
                const cfg = t !== "all" ? IOC_CFG[t] : null;
                return (
                  <button
                    key={t}
                    className={`ti-pill ${typeFilter === t ? "ti-pill-active" : ""}`}
                    style={
                      typeFilter === t && cfg
                        ? {
                            color: cfg.color,
                            borderColor: `${cfg.color}44`,
                            background: `${cfg.color}12`,
                          }
                        : {}
                    }
                    onClick={() => setTypeFilter(t)}
                  >
                    {t === "all" ? "All types" : cfg!.label}
                  </button>
                );
              },
            )}
          </div>

          {/* source filter */}
          <div className="ti-filter-group">
            {(
              ["all", "virustotal", "abuseipdb", "shodan"] as (
                | TISource
                | "all"
              )[]
            ).map((s) => {
              const cfg = s !== "all" ? SOURCE_CFG[s] : null;
              return (
                <button
                  key={s}
                  className={`ti-pill ${sourceFilter === s ? "ti-pill-active" : ""}`}
                  style={
                    sourceFilter === s && cfg
                      ? {
                          color: cfg.color,
                          borderColor: `${cfg.color}44`,
                          background: `${cfg.color}12`,
                        }
                      : {}
                  }
                  onClick={() => setSourceFilter(s as TISource | "all")}
                >
                  {s === "all" ? "All sources" : cfg!.label}
                </button>
              );
            })}
          </div>

          <span className="ti-count">
            {filtered.length} / {iocs.length}
          </span>
        </div>

        {/* list */}
        <div className="ti-list">
          {filtered.map((item) => (
            <IOCRow key={item.ioc} item={item} />
          ))}
        </div>
      </div>
    </>
  );
}

const CSS = `
.ti-error-banner { font-family:var(--font-mono); font-size:12px; color:var(--danger); background:rgba(224,60,82,0.06); border:1px solid rgba(224,60,82,0.2); border-radius:2px; padding:9px 14px; letter-spacing:0.04em; }
.ti-root {
  padding: clamp(16px, 2vw, 28px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}
.ti-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
.ti-title {
  font-family: var(--font-sans); font-size: clamp(22px, 2vw, 28px);
  font-weight: 700; color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.ti-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}
.ti-header-pills { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ti-pill-stat {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.08em; text-transform: uppercase;
  color: var(--text-muted); border: 1px solid var(--border-subtle); padding: 4px 10px; border-radius: 2px;
}
.ti-pill-danger { color: var(--danger); border-color: rgba(224,60,82,0.25); background: rgba(224,60,82,0.06); }
.ti-pill-dot { width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }

/* stats */
.ti-stats {
  display: flex; align-items: stretch; flex-wrap: wrap;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.ti-stat {
  flex: 1; min-width: 80px; padding: 12px 16px;
  display: flex; flex-direction: column; align-items: center; gap: 3px;
}
.ti-stat-val {
  font-family: var(--font-sans); font-size: 22px; font-weight: 700; line-height: 1;
}
.ti-stat-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-soft);
}
.ti-stats-div { width: 1px; background: var(--border-subtle); align-self: stretch; flex-shrink: 0; }

/* filters */
.ti-filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ti-search-wrap {
  display: flex; align-items: center; gap: 7px;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 0 10px; min-width: 160px; max-width: 220px; flex: 1;
  transition: border-color 0.2s;
}
.ti-search-wrap:focus-within { border-color: rgba(0,212,232,0.35); }
.ti-search {
  flex: 1; background: none; border: none; outline: none;
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-head); caret-color: var(--accent); padding: 8px 0;
}
.ti-search::placeholder { color: var(--text-soft); }
.ti-search-clear {
  background: none; border: none; color: var(--text-soft); font-size: 14px;
  cursor: pointer; transition: color 0.15s;
}
.ti-search-clear:hover { color: var(--danger); }
.ti-filter-group { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
.ti-pill {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.08em; text-transform: uppercase;
  padding: 4px 10px; border-radius: 2px; border: 1px solid var(--border-subtle);
  background: none; color: var(--text-muted); cursor: pointer;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.ti-pill:hover { color: var(--text-head); border-color: var(--text-soft); }
.ti-count { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); margin-left: auto; }

/* IOC list */
.ti-list { display: flex; flex-direction: column; gap: 6px; }
.ti-row {
  display: flex; align-items: center; gap: 14px;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 12px 14px 12px 12px;
  transition: border-color 0.15s, background 0.15s;
  animation: tiSlide 0.18s ease both;
}
@keyframes tiSlide { from{opacity:0;transform:translateY(-3px)} to{opacity:1;transform:translateY(0)} }
.ti-row:hover { background: var(--bg-raised); border-color: var(--text-soft); }

/* score ring */
.ti-score-col { flex-shrink: 0; }
.ti-score-ring {
  width: 44px; height: 44px; border-radius: 50%;
  border: 2px solid; display: flex; align-items: center; justify-content: center;
}
.ti-score-val {
  font-family: var(--font-sans); font-size: 14px; font-weight: 700; line-height: 1;
}

/* row body */
.ti-row-body { flex: 1; display: flex; flex-direction: column; gap: 7px; min-width: 0; }
.ti-row-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ti-ioc-type {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.ti-ioc-val {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  color: var(--text-body); word-break: break-all;
}
.ti-source {
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}

.ti-row-meta { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ti-tags { display: flex; flex-wrap: wrap; gap: 4px; }
.ti-tag {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); background: var(--bg-raised); border: 1px solid var(--border-subtle);
  padding: 1px 6px; border-radius: 2px;
}
.ti-alerts-link {
  display: flex; align-items: center; gap: 4px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  color: var(--accent); background: rgba(0,212,232,0.07);
  border: 1px solid rgba(0,212,232,0.2); border-radius: 2px;
  padding: 2px 7px; cursor: pointer;
  transition: background 0.15s;
}
.ti-alerts-link:hover { background: rgba(0,212,232,0.14); }
.ti-fetched { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); margin-left: auto; }

/* vertical threat bar */
.ti-bar-col { flex-shrink: 0; }
.ti-bar-track {
  width: 4px; height: 44px; background: var(--border-subtle); border-radius: 2px;
  overflow: hidden; display: flex; align-items: flex-end;
}
.ti-bar-fill { width: 100%; border-radius: 2px; transition: height 0.4s ease; }

@media (max-width: 768px) {
  .ti-bar-col { display: none; }
  .ti-stats { flex-wrap: wrap; }
}
`;
