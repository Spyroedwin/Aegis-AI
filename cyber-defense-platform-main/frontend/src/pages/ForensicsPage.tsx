// src/pages/ForensicsPage.tsx
import { useEffect, useRef, useMemo, useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { Network } from "vis-network";
import type { Options, Data } from "vis-network";
import { DataSet } from "vis-network/standalone";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { getIncidentChain, getIncident } from "../api/incidents";
import { getAlerts } from "../api/alerts";

// ── Types — exact match to openapi AttackChainNode / AttackChainEdge ───────
type NodeType = "host" | "attacker" | "action" | "artifact" | string;

interface ChainNode {
  id: string;
  label: string;
  type: NodeType;
  timestamp: string;
}

interface ChainEdge {
  from: string;
  to: string;
  label: string;
}

interface AttackChain {
  incidentId: string;
  incidentTitle: string;
  severity: "critical" | "high" | "medium" | "low";
  nodes: ChainNode[];
  edges: ChainEdge[];
}

// ── Mock data ──────────────────────────────────────────────────────────────
const MOCK_CHAINS: AttackChain[] = [
  {
    incidentId: "inc-001",
    incidentTitle: "Cobalt Strike C2 Beacon — 203.0.113.47",
    severity: "critical",
    nodes: [
      {
        id: "n1",
        label: "203.0.113.47",
        type: "attacker",
        timestamp: "2025-04-14T08:00:00Z",
      },
      {
        id: "n2",
        label: "invoice_Q1.exe",
        type: "artifact",
        timestamp: "2025-04-14T08:02:00Z",
      },
      {
        id: "n3",
        label: "cmd.exe /c powershell",
        type: "action",
        timestamp: "2025-04-14T08:03:00Z",
      },
      {
        id: "n4",
        label: "WORKSTATION-04",
        type: "host",
        timestamp: "2025-04-14T08:04:00Z",
      },
      {
        id: "n5",
        label: "svchost.exe (drop)",
        type: "artifact",
        timestamp: "2025-04-14T08:05:00Z",
      },
      {
        id: "n6",
        label: "POST /beacon",
        type: "action",
        timestamp: "2025-04-14T08:07:00Z",
      },
      {
        id: "n7",
        label: "DC-01 (pivot target)",
        type: "host",
        timestamp: "2025-04-14T08:10:00Z",
      },
      {
        id: "n8",
        label: "HKLM Run key write",
        type: "action",
        timestamp: "2025-04-14T08:06:00Z",
      },
    ],
    edges: [
      { from: "n1", to: "n2", label: "delivered" },
      { from: "n2", to: "n4", label: "executed on" },
      { from: "n4", to: "n3", label: "spawned" },
      { from: "n3", to: "n5", label: "dropped" },
      { from: "n5", to: "n8", label: "persistence" },
      { from: "n5", to: "n6", label: "C2 callback" },
      { from: "n6", to: "n1", label: "beacon to" },
      { from: "n4", to: "n7", label: "lateral move" },
    ],
  },
  {
    incidentId: "inc-002",
    incidentTitle: "SSH Brute Force Campaign",
    severity: "high",
    nodes: [
      {
        id: "n1",
        label: "192.168.1.240",
        type: "attacker",
        timestamp: "2025-04-14T09:00:00Z",
      },
      {
        id: "n2",
        label: "SSH Port 22",
        type: "action",
        timestamp: "2025-04-14T09:01:00Z",
      },
      {
        id: "n3",
        label: "WEB-SERVER-01",
        type: "host",
        timestamp: "2025-04-14T09:05:00Z",
      },
      {
        id: "n4",
        label: "auth.log dump",
        type: "artifact",
        timestamp: "2025-04-14T09:10:00Z",
      },
      {
        id: "n5",
        label: "crontab -e",
        type: "action",
        timestamp: "2025-04-14T09:12:00Z",
      },
    ],
    edges: [
      { from: "n1", to: "n2", label: "brute force" },
      { from: "n2", to: "n3", label: "auth success" },
      { from: "n3", to: "n4", label: "exfiltrated" },
      { from: "n3", to: "n5", label: "persistence" },
    ],
  },
];

function getMockChain(id?: string): AttackChain {
  return MOCK_CHAINS.find((c) => c.incidentId === id) ?? MOCK_CHAINS[0];
}

// ── IP Attack Map ─────────────────────────────────────────────────────────

interface AlertRow {
  id: string;
  timestamp: string;
  type: string;
  severity: string;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  confidence: number;
}

interface IpGroup {
  src_ip: string;
  alerts: AlertRow[];
  topType: string;
  topSeverity: string;
  firstSeen: string;
  lastSeen: string;
}

const MOCK_ALERTS: AlertRow[] = [
  {
    id: "a1",
    timestamp: "2025-04-14T08:01:10Z",
    type: "bruteforce",
    severity: "high",
    src_ip: "203.0.113.47",
    dst_ip: "10.0.0.5",
    src_port: 54321,
    dst_port: 22,
    confidence: 0.91,
  },
  {
    id: "a2",
    timestamp: "2025-04-14T08:02:45Z",
    type: "bruteforce",
    severity: "high",
    src_ip: "203.0.113.47",
    dst_ip: "10.0.0.6",
    src_port: 54322,
    dst_port: 22,
    confidence: 0.89,
  },
  {
    id: "a3",
    timestamp: "2025-04-14T08:04:00Z",
    type: "c2",
    severity: "critical",
    src_ip: "203.0.113.47",
    dst_ip: "10.0.0.5",
    src_port: 54400,
    dst_port: 4444,
    confidence: 0.95,
  },
  {
    id: "a4",
    timestamp: "2025-04-14T08:07:30Z",
    type: "c2",
    severity: "critical",
    src_ip: "203.0.113.47",
    dst_ip: "10.0.0.7",
    src_port: 54401,
    dst_port: 443,
    confidence: 0.87,
  },
  {
    id: "a5",
    timestamp: "2025-04-14T09:00:00Z",
    type: "scan",
    severity: "medium",
    src_ip: "192.168.1.240",
    dst_ip: "10.0.0.1",
    src_port: 12000,
    dst_port: 80,
    confidence: 0.72,
  },
  {
    id: "a6",
    timestamp: "2025-04-14T09:02:15Z",
    type: "scan",
    severity: "medium",
    src_ip: "192.168.1.240",
    dst_ip: "10.0.0.2",
    src_port: 12001,
    dst_port: 443,
    confidence: 0.68,
  },
  {
    id: "a7",
    timestamp: "2025-04-14T09:05:50Z",
    type: "bruteforce",
    severity: "high",
    src_ip: "192.168.1.240",
    dst_ip: "10.0.0.3",
    src_port: 12002,
    dst_port: 22,
    confidence: 0.88,
  },
  {
    id: "a8",
    timestamp: "2025-04-14T10:00:00Z",
    type: "dos",
    severity: "critical",
    src_ip: "198.51.100.9",
    dst_ip: "10.0.0.5",
    src_port: 31337,
    dst_port: 80,
    confidence: 0.96,
  },
  {
    id: "a9",
    timestamp: "2025-04-14T10:01:20Z",
    type: "dos",
    severity: "critical",
    src_ip: "198.51.100.9",
    dst_ip: "10.0.0.5",
    src_port: 31338,
    dst_port: 8080,
    confidence: 0.94,
  },
];

const SEV_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function groupByIp(alerts: AlertRow[]): IpGroup[] {
  const map = new Map<string, AlertRow[]>();
  for (const a of alerts) {
    const arr = map.get(a.src_ip) ?? [];
    arr.push(a);
    map.set(a.src_ip, arr);
  }
  return [...map.entries()]
    .map(([src_ip, rows]) => {
      const sorted = [...rows].sort(
        (a, b) =>
          new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
      );
      const topSev = rows.reduce(
        (best, r) =>
          (SEV_ORDER[r.severity] ?? 0) > (SEV_ORDER[best] ?? 0)
            ? r.severity
            : best,
        "low",
      );
      const typeCounts: Record<string, number> = {};
      for (const r of rows) typeCounts[r.type] = (typeCounts[r.type] ?? 0) + 1;
      const topType =
        Object.entries(typeCounts).sort((a, b) => b[1] - a[1])[0]?.[0] ??
        "unknown";
      return {
        src_ip,
        alerts: sorted,
        topType,
        topSeverity: topSev,
        firstSeen: sorted[0].timestamp,
        lastSeen: sorted[sorted.length - 1].timestamp,
      };
    })
    .sort(
      (a, b) =>
        (SEV_ORDER[b.topSeverity] ?? 0) - (SEV_ORDER[a.topSeverity] ?? 0),
    );
}

const IP_SEV_COLOR: Record<string, string> = {
  critical: "var(--danger)",
  high: "var(--warn)",
  medium: "#3b82c4",
  low: "var(--text-dim)",
};

function fmtTs(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function IpAttackMap({
  incidentId,
  alertIds,
}: {
  incidentId: string;
  alertIds: (string | number)[];
}) {
  const [alerts, setAlerts] = useState<AlertRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedIp, setExpandedIp] = useState<string | null>(null);

  useEffect(() => {
    if (IS_MOCK_AUTH) {
      const t = setTimeout(() => {
        setAlerts(MOCK_ALERTS);
        setLoading(false);
      }, 0);
      return () => clearTimeout(t);
    }
    // Fetch alerts and filter to only those belonging to this incident
    getAlerts({ limit: 200 })
      .then((res) => {
        const idSet = new Set(alertIds.map(String));
        const filtered =
          idSet.size > 0
            ? res.data.filter((a) => idSet.has(String(a.id)))
            : res.data; // fallback: show all if no alert_ids available
        setAlerts(
          filtered.map((a) => ({
            id: String(a.id),
            timestamp: a.timestamp,
            type: a.type,
            severity: a.severity,
            src_ip: a.src_ip ?? "unknown",
            dst_ip: a.dst_ip ?? "unknown",
            src_port: a.src_port,
            dst_port: a.dst_port,
            confidence: a.confidence,
          })),
        );
      })
      .catch(() => setAlerts([]))
      .finally(() => setLoading(false));
    void incidentId;
  }, [incidentId, alertIds]);

  const groups = useMemo(() => groupByIp(alerts), [alerts]);

  if (loading) {
    return (
      <div
        className="fp-timeline-card"
        style={{
          padding: "20px 16px",
          display: "flex",
          alignItems: "center",
          gap: 10,
          fontFamily: "var(--font-mono)",
          fontSize: 13,
          color: "var(--text-soft)",
        }}
      >
        <span className="fp-spinner" /> Loading attacker map…
      </div>
    );
  }

  return (
    <div className="fp-timeline-card">
      <div className="fp-tl-header">
        <svg
          width="13"
          height="13"
          viewBox="0 0 24 24"
          fill="none"
          stroke="var(--danger)"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <circle cx="12" cy="12" r="10" />
          <line x1="2" y1="12" x2="22" y2="12" />
          <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
        </svg>
        <span className="fp-graph-label">Attacker IP Map</span>
        <span className="fp-graph-hint">
          {groups.length} source{groups.length !== 1 ? "s" : ""} ·{" "}
          {alerts.length} events
        </span>
      </div>

      {groups.length === 0 ? (
        <div
          style={{
            padding: "20px 16px",
            fontFamily: "var(--font-mono)",
            fontSize: 13,
            color: "var(--text-soft)",
            textAlign: "center",
          }}
        >
          No alert data available for this incident.
        </div>
      ) : (
        <div style={{ padding: "10px 0" }}>
          {groups.map((grp) => {
            const isOpen = expandedIp === grp.src_ip;
            const sevColor = IP_SEV_COLOR[grp.topSeverity] ?? "var(--text-dim)";
            return (
              <div
                key={grp.src_ip}
                style={{ borderBottom: "1px solid var(--border-subtle)" }}
              >
                {/* IP header row */}
                <div
                  onClick={() => setExpandedIp(isOpen ? null : grp.src_ip)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 12,
                    padding: "10px 16px",
                    cursor: "pointer",
                    transition: "background 0.12s",
                  }}
                  onMouseEnter={(e) =>
                    (e.currentTarget.style.background =
                      "rgba(255,255,255,0.02)")
                  }
                  onMouseLeave={(e) =>
                    (e.currentTarget.style.background = "transparent")
                  }
                >
                  {/* Severity indicator */}
                  <span
                    style={{
                      width: 8,
                      height: 8,
                      borderRadius: "50%",
                      background: sevColor,
                      flexShrink: 0,
                      boxShadow: `0 0 6px ${sevColor}88`,
                    }}
                  />

                  {/* IP */}
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      fontWeight: 700,
                      color: "var(--text-body)",
                      minWidth: 130,
                    }}
                  >
                    {grp.src_ip}
                  </span>

                  {/* Badges */}
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      textTransform: "uppercase",
                      letterSpacing: "0.1em",
                      padding: "1px 6px",
                      borderRadius: 2,
                      border: `1px solid ${sevColor}44`,
                      color: sevColor,
                      background: `${sevColor}10`,
                    }}
                  >
                    {grp.topSeverity}
                  </span>
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      textTransform: "uppercase",
                      letterSpacing: "0.1em",
                      padding: "1px 6px",
                      borderRadius: 2,
                      border: "1px solid var(--border-subtle)",
                      color: "var(--text-muted)",
                    }}
                  >
                    {grp.topType}
                  </span>

                  {/* Event count */}
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      color: "var(--text-muted)",
                      marginLeft: "auto",
                    }}
                  >
                    {grp.alerts.length} event
                    {grp.alerts.length !== 1 ? "s" : ""}
                  </span>

                  {/* Time range */}
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      color: "var(--text-muted)",
                      minWidth: 180,
                      textAlign: "right",
                    }}
                  >
                    {fmtTs(grp.firstSeen)} → {fmtTs(grp.lastSeen)}
                  </span>

                  {/* Chevron */}
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      color: "var(--text-soft)",
                      transform: isOpen ? "rotate(90deg)" : "none",
                      display: "inline-block",
                      transition: "transform 0.15s",
                    }}
                  >
                    ▶
                  </span>
                </div>

                {/* Expanded events table */}
                {isOpen && (
                  <div
                    className="fp-ip-table-wrap"
                    style={{ margin: "0 16px 12px 32px" }}
                  >
                    <div
                      style={{
                        background: "var(--bg-base)",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: 2,
                        overflow: "hidden",
                        minWidth: 720,
                      }}
                    >
                      {/* Table header */}
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns:
                            "180px 100px 110px 90px 90px 100px 1fr",
                          gap: 0,
                          borderBottom: "1px solid var(--border-subtle)",
                          padding: "6px 12px",
                          background: "rgba(255,255,255,0.02)",
                        }}
                      >
                        {[
                          "TIMESTAMP",
                          "TYPE",
                          "SEVERITY",
                          "SRC PORT",
                          "DST PORT",
                          "TARGET IP",
                          "CONFIDENCE",
                        ].map((h) => (
                          <span
                            key={h}
                            style={{
                              fontFamily: "var(--font-mono)",
                              fontSize: 12,
                              letterSpacing: "0.1em",
                              color: "var(--text-muted)",
                              textTransform: "uppercase",
                            }}
                          >
                            {h}
                          </span>
                        ))}
                      </div>
                      {grp.alerts.map((a, i) => {
                        const rowSevColor =
                          IP_SEV_COLOR[a.severity] ?? "var(--text-dim)";
                        return (
                          <div
                            key={a.id}
                            style={{
                              display: "grid",
                              gridTemplateColumns:
                                "180px 100px 110px 90px 90px 100px 1fr",
                              gap: 0,
                              padding: "7px 12px",
                              borderBottom:
                                i < grp.alerts.length - 1
                                  ? "1px solid var(--border-subtle)"
                                  : "none",
                              transition: "background 0.1s",
                            }}
                            onMouseEnter={(e) =>
                              (e.currentTarget.style.background =
                                "rgba(255,255,255,0.02)")
                            }
                            onMouseLeave={(e) =>
                              (e.currentTarget.style.background = "transparent")
                            }
                          >
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color: "var(--text-muted)",
                              }}
                            >
                              {fmtTs(a.timestamp)}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color: "var(--text-body)",
                              }}
                            >
                              {a.type}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color: rowSevColor,
                              }}
                            >
                              {a.severity}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color: "var(--text-muted)",
                              }}
                            >
                              {a.src_port ?? "—"}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                fontWeight: 700,
                                color: "var(--accent)",
                              }}
                            >
                              {a.dst_port ?? "—"}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color: "var(--text-body)",
                              }}
                            >
                              {a.dst_ip}
                            </span>
                            <span
                              style={{
                                fontFamily: "var(--font-mono)",
                                fontSize: 12,
                                color:
                                  a.confidence > 0.85
                                    ? "var(--accent)"
                                    : a.confidence > 0.7
                                      ? "var(--warn)"
                                      : "var(--danger)",
                              }}
                            >
                              {(a.confidence * 100).toFixed(1)}%
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── Node styling per type ──────────────────────────────────────────────────
type KnownNodeType = "attacker" | "host" | "action" | "artifact";

// vis-network renders on <canvas> — CSS variables DO NOT resolve there.
// Use literal hex/rgba values. These mirror the app's CSS var values:
//   --danger: #e03c52  --accent: #00d4e8  --warn: #d4860a  --info: #3b82c4
const NODE_STYLES: Record<
  KnownNodeType,
  { color: string; border: string; font: string; shape: string }
> = {
  attacker: {
    color: "rgba(224,60,82,0.18)",
    border: "#e03c52",
    font: "#e03c52",
    shape: "diamond",
  },
  host: {
    color: "rgba(0,212,232,0.15)",
    border: "#00d4e8",
    font: "#00d4e8",
    shape: "box",
  },
  action: {
    color: "rgba(212,134,10,0.15)",
    border: "#d4860a",
    font: "#d4860a",
    shape: "ellipse",
  },
  artifact: {
    color: "rgba(59,130,196,0.15)",
    border: "#3b82c4",
    font: "#3b82c4",
    shape: "hexagon",
  },
};

// Map backend alert types → known node types
const ALERT_TYPE_MAP: Record<string, KnownNodeType> = {
  brute_force: "attacker",
  bruteforce: "attacker",
  c2: "action",
  dos: "action",
  malware: "artifact",
  port_scan: "host",
  scan: "host",
  insider: "host",
  honeypot: "host",
  anomaly: "action",
  normal: "host",
};

function getNodeStyle(type: string) {
  const knownType = (
    NODE_STYLES[type as KnownNodeType] ? type : ALERT_TYPE_MAP[type]
  ) as KnownNodeType;
  return NODE_STYLES[knownType] ?? NODE_STYLES.action;
}

const SEV_COLOR = {
  critical: "var(--danger)",
  high: "var(--warn)",
  medium: "var(--warn)",
  low: "var(--text-dim)",
};

function fmtTime(iso: string) {
  return new Date(iso).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
}

// ── vis-network graph ──────────────────────────────────────────────────────
function AttackChainGraph({ chain }: { chain: AttackChain }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const networkRef = useRef<Network | null>(null);

  const visData: Data = useMemo(() => {
    const nodes = new DataSet(
      chain.nodes.map((n) => {
        const style = getNodeStyle(n.type);
        return {
          id: n.id,
          label: `${n.label}\n${fmtTime(n.timestamp)}`,
          shape: style.shape,
          color: {
            background: style.color,
            border: style.border,
            highlight: {
              background: `${style.border}30`,
              border: style.border,
            },
            hover: { background: `${style.border}22`, border: style.border },
          },
          font: {
            color: style.font,
            face: "Space Mono, monospace",
            size: 13,
            multi: true,
          },
          borderWidth: 1.5,
          borderWidthSelected: 2.5,
          shadow:
            n.type === "attacker"
              ? {
                  enabled: true,
                  color: "#e03c5255",
                  size: 12,
                  x: 0,
                  y: 0,
                }
              : false,
        };
      }),
    );

    const edges = new DataSet(
      chain.edges.map((e, i) => ({
        id: `e${i}`,
        from: e.from,
        to: e.to,
        label: e.label,
        arrows: { to: { enabled: true, scaleFactor: 0.6 } },
        color: {
          color: "#6b7280",
          highlight: "#00d4e8",
          hover: "#9ca3af",
        },
        font: {
          color: "#9ca3af",
          face: "Space Mono, monospace",
          size: 11,
          align: "middle",
        },
        smooth: { enabled: true, type: "curvedCW", roundness: 0.15 },
        width: 1.2,
      })),
    );

    return { nodes, edges };
  }, [chain]);

  const options: Options = useMemo(
    () => ({
      layout: { improvedLayout: true, hierarchical: false },
      physics: {
        enabled: true,
        solver: "forceAtlas2Based",
        forceAtlas2Based: {
          gravitationalConstant: -60,
          centralGravity: 0.005,
          springLength: 140,
          springConstant: 0.08,
          damping: 0.4,
        },
        stabilization: { iterations: 150, fit: true },
      },
      interaction: {
        hover: true,
        tooltipDelay: 150,
        navigationButtons: false,
        keyboard: true,
        zoomView: true,
        dragView: true,
      },
      nodes: {
        margin: { top: 10, right: 10, bottom: 10, left: 10 },
        widthConstraint: { minimum: 80, maximum: 140 },
      },
      edges: { selectionWidth: 2 },
      background: "transparent",
    }),
    [],
  );

  useEffect(() => {
    if (!containerRef.current) return;
    networkRef.current = new Network(containerRef.current, visData, options);
    networkRef.current.once("stabilizationIterationsDone", () => {
      networkRef.current?.setOptions({ physics: { enabled: false } });
      networkRef.current?.fit({
        animation: { duration: 400, easingFunction: "easeInOutQuad" },
      });
    });
    return () => {
      networkRef.current?.destroy();
      networkRef.current = null;
    };
  }, [visData, options]);

  return (
    <div
      ref={containerRef}
      style={{
        width: "100%",
        height: "clamp(340px, 45vh, 520px)",
        background: "var(--bg-base)",
      }}
    />
  );
}

// ── Export buttons ─────────────────────────────────────────────────────────
function ExportButtons({
  incidentId,
  chain,
}: {
  incidentId: string;
  chain: AttackChain | null;
}) {
  const [loading, setLoading] = useState<string | null>(null);

  function handleExport(format: "pcap" | "json" | "pdf") {
    if (!IS_MOCK_AUTH) {
      import("../api/incidents").then(({ exportIncident }) => {
        setLoading(format);
        exportIncident(incidentId, format)
          .then((blob) => {
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `incident-${incidentId.toString().slice(0, 8)}.${format}`;
            a.click();
            URL.revokeObjectURL(url);
          })
          .catch(() => {})
          .finally(() => setLoading(null));
      });
      return;
    }
    setLoading(format);
    setTimeout(() => {
      setLoading(null);

      let blob: Blob;
      let filename: string;

      if (format === "json") {
        const payload = {
          incident_id: incidentId,
          title: chain?.incidentTitle ?? `Incident ${incidentId}`,
          severity: chain?.severity ?? "high",
          status: "investigating",
          exported_at: new Date().toISOString(),
          source: "AEGIS AI Cyber Defense Platform (mock)",
          nodes: chain?.nodes ?? [],
          edges: chain?.edges ?? [],
          alert_ids: [],
        };
        blob = new Blob([JSON.stringify(payload, null, 2)], {
          type: "application/json",
        });
        filename = `incident-${incidentId.slice(0, 8)}.json`;
      } else if (format === "pcap") {
        // Minimal valid libpcap file: global header + one dummy packet
        const buf = new ArrayBuffer(40);
        const view = new DataView(buf);
        // Global header
        view.setUint32(0, 0xa1b2c3d4, true); // magic
        view.setUint16(4, 2, true); // major
        view.setUint16(6, 4, true); // minor
        view.setInt32(8, 0, true); // zone
        view.setUint32(12, 0, true); // sigfigs
        view.setUint32(16, 65535, true); // snaplen
        view.setUint32(20, 1, true); // linktype ETHERNET
        // Packet record header (4 bytes payload: 00 00 00 00)
        view.setUint32(24, Math.floor(Date.now() / 1000), true); // ts_sec
        view.setUint32(28, 0, true); // ts_usec
        view.setUint32(32, 4, true); // incl_len
        view.setUint32(36, 4, true); // orig_len
        // Packet data (4 zero bytes, minimal valid capture)
        blob = new Blob([buf], { type: "application/vnd.tcpdump.pcap" });
        filename = `incident-${incidentId.slice(0, 8)}.pcap`;
      } else {
        // PDF — build a real valid minimal PDF
        const now = new Date().toISOString();
        const title = (
          chain?.incidentTitle ?? `Incident ${incidentId}`
        ).replace(/[()\\]/g, "\\$&");
        const severity = (chain?.severity ?? "unknown").toUpperCase();

        const lines = [
          "BT",
          "/F1 18 Tf",
          "50 780 Td",
          "(AEGIS AI - Cyber Incident Report) Tj",
          "/F1 11 Tf",
          "0 -30 Td",
          `(Generated: ${now}) Tj`,
          "0 -22 Td",
          `(Incident ID: ${incidentId}) Tj`,
          "0 -18 Td",
          `(Title: ${title}) Tj`,
          "0 -18 Td",
          `(Severity: ${severity}) Tj`,
          "0 -28 Td",
          "/F1 13 Tf",
          "(--- Recommended Response ---) Tj",
          "/F1 11 Tf",
          "0 -18 Td",
          "(1. Isolate affected hosts immediately.) Tj",
          "0 -18 Td",
          "(2. Review correlated alerts in AEGIS dashboard.) Tj",
          "0 -18 Td",
          "(3. Preserve forensic evidence before remediation.) Tj",
          "ET",
        ];
        const stream = lines.join("\n");
        const streamBytes = new TextEncoder().encode(stream);

        const obj1 = "<< /Type /Catalog /Pages 2 0 R >>";
        const obj2 = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
        const obj3 =
          "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] " +
          "/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>";
        const obj4Header = `<< /Length ${streamBytes.length} >>`;
        const obj5 =
          "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica " +
          "/Encoding /WinAnsiEncoding >>";

        const enc = new TextEncoder();
        const header = enc.encode("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");

        const parts: Uint8Array[] = [];
        const offsets: number[] = [];
        let pos = header.length;

        function pushObj(n: number, body: string, extra?: Uint8Array) {
          const start = enc.encode(`${n} 0 obj\n${body}\n`);
          const end = enc.encode("\nendobj\n");
          offsets.push(pos);
          parts.push(start);
          pos += start.length;
          if (extra) {
            parts.push(extra);
            pos += extra.length;
          }
          parts.push(end);
          pos += end.length;
        }

        pushObj(1, obj1);
        pushObj(2, obj2);
        pushObj(3, obj3);
        pushObj(4, `${obj4Header}\nstream\n${stream}\nendstream`);
        pushObj(5, obj5);

        const xrefOffset = pos;
        let xref = `xref\n0 6\n0000000000 65535 f \n`;
        for (const off of offsets) {
          xref += `${String(off).padStart(10, "0")} 00000 n \n`;
        }
        const trailer = `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

        const allBytes = [header, ...parts, enc.encode(xref + trailer)];
        const total = allBytes.reduce((s, a) => s + a.length, 0);
        const merged = new Uint8Array(total);
        let off = 0;
        for (const a of allBytes) {
          merged.set(a, off);
          off += a.length;
        }

        blob = new Blob([merged], { type: "application/pdf" });
        filename = `incident-${incidentId.slice(0, 8)}.pdf`;
      }

      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    }, 800);
  }

  const BTNS = [
    { format: "pcap" as const, label: "PCAP", cls: "fp-export-pcap" },
    { format: "json" as const, label: "JSON", cls: "fp-export-json" },
    { format: "pdf" as const, label: "Report", cls: "fp-export-pdf" },
  ];

  return (
    <div className="fp-exports">
      <span className="fp-exports-label">Export Evidence</span>
      {BTNS.map(({ format, label, cls }) => (
        <button
          key={format}
          className={`fp-export-btn ${cls}`}
          onClick={() => handleExport(format)}
          disabled={loading === format}
        >
          {loading === format ? (
            <span className="fp-export-spinner" />
          ) : (
            <span>⬇</span>
          )}
          {label}
        </button>
      ))}
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────
export function ForensicsPage() {
  const { id } = useParams<{ id?: string }>();
  const navigate = useNavigate();
  const [chain, setChain] = useState<AttackChain | null>(
    IS_MOCK_AUTH ? getMockChain(id) : null,
  );
  const [chainErr, setChainErr] = useState<string | null>(null);
  // alert_ids from the incident — used to filter the IP attack map
  const [incidentAlertIds, setIncidentAlertIds] = useState<(string | number)[]>(
    [],
  );

  useEffect(() => {
    if (IS_MOCK_AUTH || !id) return;

    // Fetch incident metadata (title, severity, alert_ids) and chain in parallel
    Promise.all([getIncident(id), getIncidentChain(id)])
      .then(([incident, chainRes]) => {
        setIncidentAlertIds(incident.alert_ids ?? []);
        setChain({
          incidentId: id,
          incidentTitle: incident.title ?? `Incident ${id}`,
          severity: (incident.severity as AttackChain["severity"]) ?? "high",
          nodes: chainRes.nodes ?? [],
          edges: chainRes.edges ?? [],
        });
      })
      .catch((err) => {
        setChainErr(err instanceof Error ? err.message : "Chain not available");
      });
  }, [id]);

  // No ID — user navigated to /forensics without picking an incident
  if (!id) {
    return (
      <>
        <style>{CSS}</style>
        <div
          style={{
            padding: 40,
            fontFamily: "var(--font-mono)",
            fontSize: 13,
            color: "var(--text-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 12,
            alignItems: "center",
            justifyContent: "center",
            minHeight: 300,
          }}
        >
          <svg
            width="28"
            height="28"
            viewBox="0 0 24 24"
            fill="none"
            stroke="var(--border-mid)"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="18" cy="5" r="3" />
            <circle cx="6" cy="12" r="3" />
            <circle cx="18" cy="19" r="3" />
            <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
            <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
          </svg>
          <span>
            Select an incident to view its forensics and attack chain.
          </span>
          <button
            onClick={() => navigate("/incidents")}
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 12,
              letterSpacing: "0.1em",
              textTransform: "uppercase",
              color: "var(--accent)",
              background: "rgba(0,212,232,0.07)",
              border: "1px solid rgba(0,212,232,0.25)",
              borderRadius: 2,
              padding: "6px 14px",
              cursor: "pointer",
            }}
          >
            Go to Incidents
          </button>
        </div>
      </>
    );
  }

  if (!chain) {
    return (
      <div
        style={{
          padding: 40,
          fontFamily: "var(--font-mono)",
          fontSize: 13,
          color: "var(--text-soft)",
          display: "flex",
          flexDirection: "column",
          gap: 12,
          alignItems: "center",
        }}
      >
        {chainErr ? (
          <>
            <span style={{ color: "var(--danger)" }}>⚠ {chainErr}</span>
            <span>Attack chain data not yet available for this incident.</span>
          </>
        ) : (
          <>
            <span className="fp-spinner" />
            Loading attack chain…
          </>
        )}
      </div>
    );
  }

  const sevColor = SEV_COLOR[chain.severity];

  return (
    <>
      <style>{CSS}</style>
      <div className="fp-root">
        <div className="fp-header">
          <div className="fp-header-left">
            <button className="fp-back" onClick={() => navigate("/incidents")}>
              <svg
                width="12"
                height="12"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <polyline points="15 18 9 12 15 6" />
              </svg>
              Incidents
            </button>
            <div className="fp-title-row">
              <span
                className="fp-sev"
                style={{
                  color: sevColor,
                  borderColor: `${sevColor}44`,
                  background: `${sevColor}12`,
                }}
              >
                {chain.severity}
              </span>
              <h1 className="fp-title">{chain.incidentTitle}</h1>
            </div>
            <p className="fp-sub">
              Attack chain · {chain.nodes.length} nodes · {chain.edges.length}{" "}
              edges · vis-network
            </p>
          </div>
          <ExportButtons incidentId={chain.incidentId} chain={chain} />
        </div>

        <div className="fp-graph-card">
          <div className="fp-graph-header">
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
              <circle cx="18" cy="5" r="3" />
              <circle cx="6" cy="12" r="3" />
              <circle cx="18" cy="19" r="3" />
              <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
              <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
            </svg>
            <span className="fp-graph-label">Attack Chain Graph</span>
            <span className="fp-graph-hint">
              drag · scroll to zoom · click to select
            </span>
            <div className="fp-legend">
              {(
                Object.entries(NODE_STYLES) as [
                  KnownNodeType,
                  (typeof NODE_STYLES)[KnownNodeType],
                ][]
              ).map(([type, s]) => (
                <span key={type} className="fp-leg-item">
                  <span
                    className="fp-leg-dot"
                    style={{ background: s.border }}
                  />
                  {type}
                </span>
              ))}
            </div>
          </div>
          {chain.nodes.length === 0 ? (
            <div
              style={{
                padding: "32px 16px",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                gap: 10,
                fontFamily: "var(--font-mono)",
                fontSize: 13,
                color: "var(--text-soft)",
                background: "var(--bg-base)",
              }}
            >
              <svg
                width="24"
                height="24"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--border-mid)"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <circle cx="18" cy="5" r="3" />
                <circle cx="6" cy="12" r="3" />
                <circle cx="18" cy="19" r="3" />
                <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
                <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
              </svg>
              No attack chain data available for this incident.
            </div>
          ) : (
            <AttackChainGraph chain={chain} />
          )}
        </div>

        <div className="fp-timeline-card">
          <div className="fp-tl-header">
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--warn)"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="12" cy="12" r="10" />
              <polyline points="12 6 12 12 16 14" />
            </svg>
            <span className="fp-graph-label">Event Timeline</span>
          </div>
          <div className="fp-tl-list">
            {chain.nodes.length === 0 ? (
              <div
                style={{
                  padding: "16px 0",
                  fontFamily: "var(--font-mono)",
                  fontSize: 13,
                  color: "var(--text-soft)",
                  textAlign: "center",
                }}
              >
                No events to display.
              </div>
            ) : (
              [...chain.nodes]
                .sort(
                  (a, b) =>
                    new Date(a.timestamp).getTime() -
                    new Date(b.timestamp).getTime(),
                )
                .map((node, i, arr) => {
                  const s = getNodeStyle(node.type);
                  return (
                    <div key={node.id} className="fp-tl-row">
                      <div className="fp-tl-line-col">
                        <div
                          className="fp-tl-dot"
                          style={{
                            background: s.border,
                            boxShadow: `0 0 6px ${s.border}88`,
                          }}
                        />
                        {i < arr.length - 1 && (
                          <div className="fp-tl-connector" />
                        )}
                      </div>
                      <div className="fp-tl-content">
                        <div className="fp-tl-row-top">
                          <span
                            className="fp-tl-type"
                            style={{
                              color: s.border,
                              borderColor: `${s.border}33`,
                            }}
                          >
                            {node.type}
                          </span>
                          <span className="fp-tl-label">{node.label}</span>
                          <span className="fp-tl-time">
                            {fmtTime(node.timestamp)}
                          </span>
                        </div>
                      </div>
                    </div>
                  );
                })
            )}
          </div>
        </div>

        <IpAttackMap
          incidentId={chain.incidentId}
          alertIds={incidentAlertIds}
        />
      </div>
    </>
  );
}

const CSS = `
.fp-root { padding: clamp(16px, 2vw, 28px); background: var(--bg-base); min-height: 100%; display: flex; flex-direction: column; gap: 16px; box-sizing: border-box; }
.fp-header { display: flex; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
.fp-header-left { display: flex; flex-direction: column; gap: 6px; }
.fp-back { display: flex; align-items: center; gap: 5px; background: none; border: none; padding: 0; font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-soft); cursor: pointer; transition: color 0.15s; }
.fp-back:hover { color: var(--accent); }
.fp-title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.fp-sev { font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; padding: 2px 8px; border-radius: 2px; border: 1px solid; flex-shrink: 0; }
.fp-title { font-family: var(--font-sans); font-size: clamp(18px, 1.8vw, 24px); font-weight: 700; color: var(--text-head); margin: 0; letter-spacing: -0.02em; }
.fp-sub { font-family: var(--font-mono); font-size: 13px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-muted); margin: 0; }
.fp-exports { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.fp-exports-label { font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-soft); margin-right: 4px; }
.fp-export-btn { display: flex; align-items: center; gap: 6px; font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; padding: 6px 12px; border-radius: 2px; cursor: pointer; transition: background 0.15s, box-shadow 0.15s; }
.fp-export-btn:disabled { opacity: 0.5; cursor: wait; }
.fp-export-pcap { color: var(--accent); border: 1px solid rgba(0,212,232,0.25); background: rgba(0,212,232,0.06); }
.fp-export-pcap:hover:not(:disabled) { background: rgba(0,212,232,0.12); box-shadow: 0 0 12px rgba(0,212,232,0.15); }
.fp-export-json { color: var(--info); border: 1px solid rgba(59,130,196,0.25); background: rgba(59,130,196,0.06); }
.fp-export-json:hover:not(:disabled) { background: rgba(59,130,196,0.12); box-shadow: 0 0 12px rgba(59,130,196,0.15); }
.fp-export-pdf  { color: var(--warn); border: 1px solid rgba(212,134,10,0.25); background: rgba(212,134,10,0.06); }
.fp-export-pdf:hover:not(:disabled)  { background: rgba(212,134,10,0.12);  box-shadow: 0 0 12px rgba(212,134,10,0.15);  }
.fp-export-spinner { width: 10px; height: 10px; border-radius: 50%; border: 2px solid rgba(255,255,255,0.15); border-top-color: currentColor; animation: fpSpin 0.7s linear infinite; flex-shrink: 0; }
@keyframes fpSpin { to { transform: rotate(360deg); } }
.fp-graph-card { background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden; }
.fp-graph-header { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding: 12px 16px 10px; border-bottom: 1px solid var(--border-subtle); }
.fp-graph-label { font-family: var(--font-mono); font-size: 13px; letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-muted); flex: 1; }
.fp-graph-hint { font-family: var(--font-mono); font-size: 12px; color: var(--text-soft); }
.fp-legend { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.fp-leg-item { display: flex; align-items: center; gap: 5px; font-family: var(--font-mono); font-size: 12px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted); }
.fp-leg-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.fp-timeline-card { background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden; }
.fp-tl-header { display: flex; align-items: center; gap: 8px; padding: 12px 16px 10px; border-bottom: 1px solid var(--border-subtle); }
.fp-tl-list { padding: 16px 16px 4px; display: flex; flex-direction: column; }
.fp-tl-row { display: flex; align-items: flex-start; gap: 14px; }
.fp-tl-line-col { display: flex; flex-direction: column; align-items: center; width: 12px; flex-shrink: 0; padding-top: 2px; }
.fp-tl-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; z-index: 1; }
.fp-tl-connector { width: 1px; flex: 1; min-height: 20px; background: linear-gradient(180deg, var(--border-subtle) 0%, transparent 100%); margin: 3px 0; }
.fp-tl-content { flex: 1; padding-bottom: 16px; }
.fp-tl-row:last-child .fp-tl-content { padding-bottom: 4px; }
.fp-tl-row-top { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.fp-tl-type { font-family: var(--font-mono); font-size: 13px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; padding: 1px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0; }
.fp-tl-label { font-family: var(--font-mono); font-size: 13px; font-weight: 700; color: var(--text-body); flex: 1; }
.fp-tl-time { font-family: var(--font-mono); font-size: 13px; color: var(--text-muted); flex-shrink: 0; }
.fp-ip-table-wrap { overflow-x: auto; }
@media (max-width: 768px) { .fp-header { flex-direction: column; } .fp-exports { flex-wrap: wrap; } }
`;
