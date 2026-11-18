// src/pages/SignaturesPage.tsx
import { useEffect, useMemo, useState } from "react";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { useRole } from "../hooks/useRole";
import {
  getSignatures,
  approveSignature,
  rejectSignature,
  rollbackSignature,
  getEngineStatus,
} from "../api/signatures";
import type { EngineStatus, Signature, SignatureStatus } from "../types/signature";

// ── Mock data ──────────────────────────────────────────────────────────────
const MOCK_SIGNATURES: Signature[] = [
  {
    id: crypto.randomUUID(),
    rule: `alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"AEGIS-AI Cobalt Strike SMB Beacon"; flow:established,to_server; content:"|ff|SMB"; depth:4; content:"|05 00|"; distance:0; within:2; threshold:type both,track by_src,count 3,seconds 60; classtype:trojan-activity; sid:9000001; rev:1;)`,
    status: "pending",
    generated_from: "cuckoo-report-a3f5c2",
    created_at: new Date(Date.now() - 1000 * 60 * 14).toISOString(),
  },
  {
    id: crypto.randomUUID(),
    rule: `alert dns $HOME_NET any -> any 53 (msg:"AEGIS-AI C2 DNS Beacon Pattern"; dns.query; content:"185-220-101"; nocase; classtype:trojan-activity; sid:9000002; rev:1;)`,
    status: "pending",
    generated_from: "cuckoo-report-b5d7e9",
    created_at: new Date(Date.now() - 1000 * 60 * 31).toISOString(),
  },
  {
    id: crypto.randomUUID(),
    rule: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"AEGIS-AI PowerShell Dropper HTTP POST"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/stage2"; nocase; classtype:trojan-activity; sid:9000003; rev:1;)`,
    status: "approved",
    generated_from: "cuckoo-report-c9f1a3",
    created_at: new Date(Date.now() - 1000 * 60 * 60 * 3).toISOString(),
  },
  {
    id: crypto.randomUUID(),
    rule: `alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"AEGIS-AI Metasploit Default Port Outbound"; flow:established,to_server; threshold:type limit,track by_src,count 1,seconds 300; classtype:trojan-activity; sid:9000004; rev:1;)`,
    status: "active",
    generated_from: "cuckoo-report-d2b4c6",
    created_at: new Date(Date.now() - 1000 * 60 * 60 * 8).toISOString(),
  },
  {
    id: crypto.randomUUID(),
    rule: `alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"AEGIS-AI ICMP Tunnel Data Exfil"; icode:0; dsize:>100; threshold:type both,track by_src,count 10,seconds 30; classtype:policy-violation; sid:9000005; rev:1;)`,
    status: "rejected",
    generated_from: "cuckoo-report-e4f6a8",
    created_at: new Date(Date.now() - 1000 * 60 * 60 * 12).toISOString(),
  },
];

// ── Config ─────────────────────────────────────────────────────────────────
const STATUS_CFG: Record<
  SignatureStatus,
  { color: string; bg: string; label: string }
> = {
  pending: { color: "var(--warn)", bg: "rgba(212,134,10,0.1)", label: "Pending" },
  approved: { color: "var(--accent)", bg: "rgba(0,212,232,0.1)", label: "Approved" },
  rejected: { color: "var(--danger)", bg: "rgba(224,60,82,0.1)", label: "Rejected" },
  active: { color: "var(--accent)", bg: "rgba(34,211,238,0.1)", label: "Active" },
  canary: { color: "var(--accent)", bg: "rgba(0,212,232,0.1)", label: "Canary (live)" },
  rolled_back: { color: "var(--warn)", bg: "rgba(212,134,10,0.1)", label: "Rolled back" },
  validation_failed: { color: "var(--danger)", bg: "rgba(224,60,82,0.1)", label: "Validation failed" },
};
const UNKNOWN_STATUS = { color: "var(--text-dim, #888)", bg: "rgba(136,136,136,0.1)", label: "Unknown" };

const STATUS_FILTERS: (SignatureStatus | "all")[] = [
  "all",
  "pending",
  "canary",
  "active",
  "validation_failed",
  "rolled_back",
  "rejected",
];

function fmtRelative(iso: string) {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// Highlight Suricata rule keywords
function RuleHighlight({ rule }: { rule: string }) {
  const parts = rule.split(
    /(\balert\b|\btcp\b|\budp\b|\bdns\b|\bhttp\b|\bicmp\b|\bmsg\b|\bcontent\b|\bflow\b|\bclasstype\b|\bsid\b|\brev\b|\bthreshold\b)/g,
  );
  const KEYWORDS = new Set([
    "alert",
    "tcp",
    "udp",
    "dns",
    "http",
    "icmp",
    "msg",
    "content",
    "flow",
    "classtype",
    "sid",
    "rev",
    "threshold",
  ]);
  return (
    <code className="sig-rule-code">
      {parts.map((p, i) =>
        KEYWORDS.has(p) ? (
          <span key={i} className="sig-kw">
            {p}
          </span>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </code>
  );
}

// ── Signature row ──────────────────────────────────────────────────────────
function SigRow({
  sig,
  canAct,
  busy,
  onApprove,
  onReject,
  onRollback,
}: {
  sig: Signature;
  canAct: boolean;
  busy: boolean;
  onApprove: (id: string) => void;
  onReject: (id: string) => void;
  onRollback: (id: string) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const status = STATUS_CFG[sig.status] ?? { ...UNKNOWN_STATUS, label: String(sig.status) };

  return (
    <div className={`sig-row ${expanded ? "sig-row-expanded" : ""}`}>
      <div className="sig-row-main" onClick={() => setExpanded((p) => !p)}>
        <div className="sig-row-left">
          <span
            className="sig-status"
            style={{
              color: status.color,
              background: status.bg,
              borderColor: `${status.color}33`,
            }}
          >
            <span
              className="sig-status-dot"
              style={{ background: status.color }}
            />
            {status.label}
          </span>
          <span className="sig-rule-preview">{sig.rule.slice(0, 72)}…</span>
        </div>
        <div className="sig-row-right">
          <span className="sig-source">from {sig.generated_from}</span>
          <span className="sig-time">{fmtRelative(sig.created_at)}</span>
          <span className={`sig-chevron ${expanded ? "sig-chevron-open" : ""}`}>
            ›
          </span>
        </div>
      </div>

      {/* expanded diff view */}
      {expanded && (
        <div className="sig-expand">
          <div className="sig-diff-header">
            <span className="sig-diff-label">Raw Suricata Rule</span>
            <span className="sig-diff-id">{String(sig.id).slice(0, 8)}…</span>
          </div>
          <div className="sig-diff">
            <div className="sig-diff-line">
              <span className="sig-diff-plus">+</span>
              <RuleHighlight rule={sig.rule} />
            </div>
          </div>

          <div className="sig-diff-header">
            <span className="sig-diff-label">
              {sig.origin ?? "unknown origin"}
              {sig.sid ? ` · sid ${sig.sid}` : ""}
              {sig.validated ? " · ✓ replay-validated" : " · not yet validated (approve validates first)"}
            </span>
          </div>
          {sig.status_reason && (
            <div className="sig-error-banner">Reason: {sig.status_reason}</div>
          )}
          {!!sig.validation_failures?.length && (
            <div className="sig-error-banner">
              Validation failed: {sig.validation_failures.join("; ")}
            </div>
          )}

          {canAct && (sig.status === "canary" || sig.status === "active") && (
            <div className="sig-actions">
              <button
                className="sig-btn-reject"
                disabled={busy}
                onClick={(e) => {
                  e.stopPropagation();
                  onRollback(String(sig.id));
                }}
              >
                ↩ Roll back — remove from Suricata
              </button>
            </div>
          )}

          {/* action buttons — pending / failed-validation */}
          {canAct && (sig.status === "pending" || sig.status === "validation_failed") && (
            <div className="sig-actions">
              <button
                className="sig-btn-approve"
                disabled={busy}
                onClick={(e) => {
                  e.stopPropagation();
                  onApprove(String(sig.id));
                }}
              >
                {busy ? "Validating & deploying…" : "✓ Approve — validate and push to Suricata"}
              </button>
              <button
                className="sig-btn-reject"
                disabled={busy}
                onClick={(e) => {
                  e.stopPropagation();
                  onReject(String(sig.id));
                }}
              >
                ✕ Reject — send RL feedback
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────
export function SignaturesPage() {
  const { isAdmin } = useRole();
  const [statusFilter, setStatusFilter] = useState<SignatureStatus | "all">(
    "all",
  );
  const [sigs, setSigs] = useState<Signature[]>(
    IS_MOCK_AUTH ? MOCK_SIGNATURES : [],
  );
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [actionOk, setActionOk] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [engine, setEngine] = useState<EngineStatus | null>(null);

  const reload = () =>
    getSignatures()
      .then((res) => {
        setSigs(res.data);
        setLoadErr(null);
      })
      .catch((err) =>
        setLoadErr(err instanceof Error ? err.message : "Failed to load"),
      );

  useEffect(() => {
    if (IS_MOCK_AUTH) return;
    reload();
    getEngineStatus().then(setEngine).catch(() => setEngine(null));
    const t = setInterval(reload, 15_000);
    return () => clearInterval(t);
  }, []);

  const filtered = useMemo(
    () =>
      sigs.filter((s) => statusFilter === "all" || s.status === statusFilter),
    [sigs, statusFilter],
  );

  // No optimistic updates: the status shown is always what the server actually did,
  // and any server-side refusal is shown instead of silently reverting.
  async function run(id: string, fn: () => Promise<string>) {
    setActionErr(null);
    setActionOk(null);
    setBusyId(id);
    try {
      setActionOk(await fn());
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusyId(null);
      await reload();
      getEngineStatus().then(setEngine).catch(() => undefined);
    }
  }

  async function handleApprove(id: string) {
    if (IS_MOCK_AUTH) {
      setSigs((prev) => prev.map((s) => (s.id === id ? { ...s, status: "canary" } : s)));
      return;
    }
    await run(id, async () => {
      const r = await approveSignature(id);
      return `Deployed to Suricata as ${r.status}${r.sid ? ` (sid ${r.sid})` : ""}.`;
    });
  }

  async function handleReject(id: string, reason?: string) {
    if (IS_MOCK_AUTH) {
      setSigs((prev) => prev.map((s) => (s.id === id ? { ...s, status: "rejected" } : s)));
      return;
    }
    await run(id, async () => {
      await rejectSignature(id, reason);
      return "Signature rejected.";
    });
  }

  async function handleRollback(id: string) {
    const reason = window.prompt("Reason for rolling this rule back?", "analyst rollback");
    if (!reason) return;
    await run(id, async () => {
      await rollbackSignature(id, reason);
      return "Rule removed from Suricata.";
    });
  }

  const pending = sigs.filter((s) => s.status === "pending").length;
  const active = sigs.filter((s) => s.status === "active" || s.status === "canary").length;

  return (
    <>
      <style>{CSS}</style>
      <div className="sig-root">
        {loadErr && <div className="sig-error-banner">⚠ {loadErr}</div>}
        {actionErr && <div className="sig-error-banner">⚠ {actionErr}</div>}
        {actionOk && <div className="sig-error-banner" style={{ color: "var(--accent)" }}>✓ {actionOk}</div>}
        {engine && !engine.ready && (
          <div className="sig-error-banner">
            ⚠ Suricata deploy is not ready:
            {engine.checks.filter((c) => !c.ok).map((c) => (
              <div key={c.name}>
                • {c.name}{c.fix ? ` — ${c.fix}` : ""}
              </div>
            ))}
          </div>
        )}
        {/* header */}
        <div className="sig-header">
          <div>
            <h1 className="sig-title">Signatures</h1>
            <p className="sig-sub">
              AI-generated Suricata rules · approve to deploy · reject feeds RL
              agent
            </p>
          </div>
          <div className="sig-header-right">
            {pending > 0 && (
              <span className="sig-pending-badge">
                <span className="sig-pending-dot" />
                {pending} pending review
              </span>
            )}
            {isAdmin && <span className="sig-admin-badge">⚙ Admin</span>}
          </div>
        </div>

        {/* stats */}
        <div className="sig-stats">
          {(
            ["pending", "canary", "active", "rolled_back", "rejected"] as SignatureStatus[]
          ).map((s) => {
            const cfg = STATUS_CFG[s];
            const count = sigs.filter((sig) => sig.status === s).length;
            return (
              <div key={s} className="sig-stat">
                <span className="sig-stat-val" style={{ color: cfg.color }}>
                  {count}
                </span>
                <span className="sig-stat-label">{s}</span>
              </div>
            );
          })}
          <div className="sig-stats-div" />
          <div className="sig-stat">
            <span className="sig-stat-val" style={{ color: "var(--accent)" }}>
              {active}
            </span>
            <span className="sig-stat-label">in suricata</span>
          </div>
        </div>

        {/* filters */}
        <div className="sig-filters">
          {STATUS_FILTERS.map((f) => {
            const cfg = f !== "all" ? STATUS_CFG[f] : null;
            return (
              <button
                key={f}
                className={`sig-pill ${statusFilter === f ? "sig-pill-active" : ""}`}
                style={
                  statusFilter === f && cfg
                    ? {
                        color: cfg.color,
                        borderColor: `${cfg.color}44`,
                        background: cfg.bg,
                      }
                    : {}
                }
                onClick={() => setStatusFilter(f)}
              >
                {cfg && (
                  <span
                    className="sig-pill-dot"
                    style={{ background: cfg.color }}
                  />
                )}
                {f === "all" ? "All" : cfg!.label}
              </button>
            );
          })}
          <span className="sig-count">
            {filtered.length} / {sigs.length}
          </span>
        </div>

        {/* list */}
        {filtered.length === 0 ? (
          <div className="sig-empty">No signatures match filter</div>
        ) : (
          <div className="sig-list">
            {filtered.map((sig) => (
              <SigRow
                key={sig.id}
                sig={sig}
                canAct={isAdmin}
                busy={busyId === String(sig.id)}
                onApprove={handleApprove}
                onReject={handleReject}
                onRollback={handleRollback}
              />
            ))}
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
.sig-root {
  padding: clamp(16px, 2vw, 28px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}
.sig-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 10px;
}
.sig-title {
  font-family: var(--font-sans); font-size: clamp(22px, 2vw, 28px);
  font-weight: 700; color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.sig-sub {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.06em; text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}
.sig-header-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.sig-pending-badge {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--warn); border: 1px solid rgba(212,134,10,0.3);
  background: rgba(212,134,10,0.08); padding: 4px 10px; border-radius: 2px;
}
.sig-pending-dot {
  width: 6px; height: 6px; border-radius: 50%; background: var(--warn);
  animation: sigPulse 1.2s ease-in-out infinite;
}
@keyframes sigPulse { 0%,100%{opacity:1} 50%{opacity:0.3} }
.sig-admin-badge {
  font-family: var(--font-mono); font-size: 14px; letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--danger); border: 1px solid rgba(224,60,82,0.25);
  background: rgba(224,60,82,0.06); padding: 4px 10px; border-radius: 2px;
}

/* stats */
.sig-stats {
  display: flex; align-items: stretch; flex-wrap: wrap;
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
}
.sig-stat {
  flex: 1; min-width: 80px; padding: 14px 20px;
  display: flex; flex-direction: column; align-items: center; gap: 4px;
}
.sig-stat-val {
  font-family: var(--font-sans); font-size: 26px; font-weight: 700; line-height: 1;
}
.sig-stat-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
}
.sig-stats-div { width: 1px; background: var(--border-subtle); align-self: stretch; flex-shrink: 0; }

/* filters */
.sig-filters { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.sig-pill {
  display: flex; align-items: center; gap: 5px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 4px 10px; border-radius: 2px; border: 1px solid var(--border-subtle);
  background: none; color: var(--text-muted); cursor: pointer;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.sig-pill:hover { color: var(--text-head); border-color: var(--text-soft); }
.sig-pill-dot { width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }
.sig-count { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); margin-left: auto; }

/* list */
.sig-list { display: flex; flex-direction: column; gap: 6px; }
.sig-row {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  overflow: hidden; transition: border-color 0.15s;
  animation: sigSlide 0.18s ease both;
}
@keyframes sigSlide { from{opacity:0;transform:translateY(-3px)} to{opacity:1;transform:translateY(0)} }
.sig-row:hover { border-color: var(--text-soft); }
.sig-row-expanded { border-color: rgba(0,212,232,0.2); }

.sig-row-main {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 16px; gap: 12px; cursor: pointer;
}
.sig-row-left { display: flex; align-items: center; gap: 10px; flex: 1; min-width: 0; }
.sig-status {
  display: flex; align-items: center; gap: 5px; flex-shrink: 0;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 2px 7px; border-radius: 2px; border: 1px solid;
}
.sig-status-dot { width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }
.sig-rule-preview {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-muted);
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.sig-row-right { display: flex; align-items: center; gap: 12px; flex-shrink: 0; }
.sig-source { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); }
.sig-time   { font-family: var(--font-mono); font-size: 14px; color: var(--text-soft); }
.sig-chevron {
  font-size: 16px; color: var(--text-soft); transition: transform 0.2s; line-height: 1;
}
.sig-chevron-open { transform: rotate(90deg); color: var(--accent); }

/* expanded diff view */
.sig-expand {
  border-top: 1px solid var(--border-subtle); padding: 0;
  animation: sigExpand 0.18s ease both;
}
@keyframes sigExpand { from{opacity:0} to{opacity:1} }
.sig-diff-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 8px 16px; background: #0a0f1e;
  border-bottom: 1px solid var(--border-subtle);
}
.sig-diff-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.07em; text-transform: uppercase; color: var(--text-soft);
}
.sig-diff-id { font-family: var(--font-mono); font-size: 14px; color: var(--border-subtle); }

.sig-diff { padding: 12px 16px; overflow-x: auto; }
.sig-diff-line { display: flex; align-items: flex-start; gap: 12px; }
.sig-diff-plus {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--accent); flex-shrink: 0; margin-top: 1px;
}
.sig-rule-code {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); line-height: 1.7; white-space: pre-wrap; word-break: break-all;
}
.sig-kw { color: var(--accent); font-weight: 700; }

/* action buttons */
.sig-actions {
  display: flex; gap: 10px; padding: 12px 16px;
  border-top: 1px solid var(--border-subtle); background: rgba(0,0,0,0.2);
}
.sig-btn-approve {
  flex: 1; padding: 8px 16px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--accent); border: 1px solid rgba(0,212,232,0.3);
  background: rgba(0,212,232,0.07); border-radius: 2px; cursor: pointer;
  transition: background 0.15s, box-shadow 0.15s;
}
.sig-btn-approve:hover { background: rgba(0,212,232,0.14); box-shadow: 0 0 14px rgba(0,212,232,0.2); }
.sig-btn-reject {
  flex: 1; padding: 8px 16px;
  font-family: var(--font-mono); font-size: 14px; font-weight: 700;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--danger); border: 1px solid rgba(224,60,82,0.3);
  background: rgba(224,60,82,0.07); border-radius: 2px; cursor: pointer;
  transition: background 0.15s, box-shadow 0.15s;
}
.sig-btn-reject:hover { background: rgba(224,60,82,0.14); box-shadow: 0 0 14px rgba(224,60,82,0.2); }

.sig-empty {
  padding: 60px 20px; text-align: center;
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft);
}
`;
