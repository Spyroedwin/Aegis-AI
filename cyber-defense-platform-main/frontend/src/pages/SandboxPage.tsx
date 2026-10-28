// src/pages/SandboxPage.tsx
import { useState } from "react";
import { IS_MOCK_AUTH } from "../api/mockAuth";

/* ── Types ── */
interface StaticAnalysis {
  file_name: string;
  file_type: string;
  file_size: number; // bytes
  md5: string;
  sha1: string;
  sha256: string;
  ssdeep: string;
  pe_info?: {
    compile_time: string;
    entry_point: string;
    sections: { name: string; virtual_size: number; entropy: number }[];
    imports: { dll: string; functions: string[] }[];
  };
  strings_of_interest: string[];
  yara_matches: {
    rule: string;
    description: string;
    severity: "high" | "medium" | "low";
  }[];
}

interface NetworkCall {
  protocol: "TCP" | "UDP" | "HTTP" | "HTTPS" | "DNS";
  dst_ip: string;
  dst_port: number;
  hostname?: string;
  method?: string;
  url?: string;
  bytes_sent: number;
  bytes_recv: number;
}

interface ProcessNode {
  pid: number;
  ppid: number;
  name: string;
  cmd: string;
  suspicious: boolean;
  children?: ProcessNode[];
}

interface DroppedFile {
  name: string;
  path: string;
  type: string;
  sha256: string;
  suspicious: boolean;
}

interface DynamicAnalysis {
  duration_seconds: number;
  vm_os: string;
  network_calls: NetworkCall[];
  process_tree: ProcessNode;
  dropped_files: DroppedFile[];
  registry_keys: { action: "read" | "write" | "delete"; key: string }[];
  mutexes: string[];
}

interface IOC {
  value: string;
  ioc_type: "ip" | "domain" | "hash" | "url" | "mutex";
  context: string;
  threat_score: number; // 0–100
}

interface SandboxReport {
  id: string;
  file_name: string;
  submitted_at: string;
  status: "pending" | "running" | "complete" | "failed";
  verdict: "malicious" | "suspicious" | "clean";
  score: number; // 0–10
  static: StaticAnalysis;
  dynamic: DynamicAnalysis;
  iocs: IOC[];
}

/* ── Mock data ── */
const MOCK_REPORTS: SandboxReport[] = [
  {
    id: "rpt-001",
    file_name: "invoice_Q1_2025.exe",
    submitted_at: "2025-04-10T08:14:00Z",
    status: "complete",
    verdict: "malicious",
    score: 9.2,
    static: {
      file_name: "invoice_Q1_2025.exe",
      file_type: "PE32 executable (GUI) Intel 80386",
      file_size: 284672,
      md5: "a3f5c2d1e8b4a9f6c7d2e3b1a4f5c6d7",
      sha1: "b4c6d8e2f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1",
      sha256:
        "c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7",
      ssdeep: "6144:abc123def456ghi789jkl012mno345pqr678stu901:vwx234yz567",
      pe_info: {
        compile_time: "2025-03-28T14:22:00Z",
        entry_point: "0x00401000",
        sections: [
          { name: ".text", virtual_size: 131072, entropy: 7.82 },
          { name: ".data", virtual_size: 49152, entropy: 6.14 },
          { name: ".rsrc", virtual_size: 98304, entropy: 7.96 },
          { name: ".packed", virtual_size: 4096, entropy: 7.99 },
        ],
        imports: [
          {
            dll: "KERNEL32.dll",
            functions: [
              "VirtualAlloc",
              "WriteProcessMemory",
              "CreateRemoteThread",
              "LoadLibraryA",
            ],
          },
          {
            dll: "WS2_32.dll",
            functions: ["WSAStartup", "connect", "send", "recv"],
          },
          {
            dll: "ADVAPI32.dll",
            functions: ["RegOpenKeyExA", "RegSetValueExA", "CryptEncrypt"],
          },
        ],
      },
      strings_of_interest: [
        "cmd.exe /c powershell -enc",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "http://185.220.101.47/beacon",
        "Mozilla/5.0 (compatible; MSIE 10.0)",
        "CreateRemoteThread",
        "VirtualProtect",
      ],
      yara_matches: [
        {
          rule: "APT_Cobalt_Strike_Beacon",
          description: "Cobalt Strike beacon pattern detected",
          severity: "high",
        },
        {
          rule: "MAL_PowerShell_Dropper",
          description: "PowerShell dropper via cmd.exe",
          severity: "high",
        },
        {
          rule: "SUSP_PE_High_Entropy_Section",
          description: "Packed section with entropy > 7.9",
          severity: "medium",
        },
      ],
    },
    dynamic: {
      duration_seconds: 120,
      vm_os: "Windows 10 x64 (1903)",
      network_calls: [
        {
          protocol: "DNS",
          dst_ip: "8.8.8.8",
          dst_port: 53,
          hostname: "185-220-101-47.nip.io",
          bytes_sent: 64,
          bytes_recv: 128,
        },
        {
          protocol: "HTTP",
          dst_ip: "185.220.101.47",
          dst_port: 80,
          hostname: "185.220.101.47",
          method: "POST",
          url: "/beacon",
          bytes_sent: 4096,
          bytes_recv: 512,
        },
        {
          protocol: "HTTPS",
          dst_ip: "185.220.101.47",
          dst_port: 443,
          hostname: "185.220.101.47",
          method: "GET",
          url: "/stage2",
          bytes_sent: 128,
          bytes_recv: 65536,
        },
        {
          protocol: "TCP",
          dst_ip: "10.0.0.1",
          dst_port: 445,
          bytes_sent: 0,
          bytes_recv: 0,
        },
      ],
      process_tree: {
        pid: 3452,
        ppid: 0,
        name: "invoice_Q1_2025.exe",
        cmd: "invoice_Q1_2025.exe",
        suspicious: false,
        children: [
          {
            pid: 4120,
            ppid: 3452,
            name: "cmd.exe",
            cmd: "cmd.exe /c powershell -enc JABXAG...",
            suspicious: true,
            children: [
              {
                pid: 5088,
                ppid: 4120,
                name: "powershell.exe",
                cmd: "powershell -enc JABXAG...",
                suspicious: true,
                children: [],
              },
            ],
          },
          {
            pid: 4220,
            ppid: 3452,
            name: "svchost.exe",
            cmd: "svchost.exe -k netsvcs",
            suspicious: true,
            children: [],
          },
        ],
      },
      dropped_files: [
        {
          name: "svchоst.exe",
          path: "C:\\Windows\\Temp\\svchоst.exe",
          type: "PE32 executable",
          sha256: "d8e2f4a6b8c2d4e6f8a2b4c6d8e2f4a6",
          suspicious: true,
        },
        {
          name: "config.bin",
          path: "C:\\Users\\SYSTEM\\AppData\\Local\\config.bin",
          type: "data",
          sha256: "e9f3a5b7c9d3e5f7a9b3c5d7e9f3a5b7",
          suspicious: true,
        },
        {
          name: "~tmp4421.tmp",
          path: "C:\\Windows\\Temp\\~tmp4421.tmp",
          type: "data",
          sha256: "f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1",
          suspicious: false,
        },
      ],
      registry_keys: [
        {
          action: "write",
          key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdate",
        },
        {
          action: "write",
          key: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\svchost",
        },
        {
          action: "read",
          key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        },
        {
          action: "delete",
          key: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
        },
      ],
      mutexes: [
        "Global\\{A3F5C2D1-E8B4-A9F6-C7D2-E3B1A4F5C6D7}",
        "Local\\CobaltStrikeMutex_v4",
      ],
    },
    iocs: [
      {
        value: "185.220.101.47",
        ioc_type: "ip",
        context: "C2 beacon endpoint",
        threat_score: 97,
      },
      {
        value: "185-220-101-47.nip.io",
        ioc_type: "domain",
        context: "DNS resolution for C2",
        threat_score: 92,
      },
      {
        value:
          "c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7",
        ioc_type: "hash",
        context: "SHA256 of sample",
        threat_score: 100,
      },
      {
        value: "http://185.220.101.47/beacon",
        ioc_type: "url",
        context: "POST beacon URL",
        threat_score: 97,
      },
      {
        value: "d8e2f4a6b8c2d4e6f8a2b4c6d8e2f4a6",
        ioc_type: "hash",
        context: "SHA256 of dropped svchоst.exe",
        threat_score: 88,
      },
      {
        value: "Global\\{A3F5C2D1-E8B4-A9F6-C7D2-E3B1A4F5C6D7}",
        ioc_type: "mutex",
        context: "Cobalt Strike mutex",
        threat_score: 85,
      },
    ],
  },
  {
    id: "rpt-002",
    file_name: "opencanary_capture_0x3f.pcap",
    submitted_at: "2025-04-10T11:40:00Z",
    status: "complete",
    verdict: "suspicious",
    score: 5.8,
    static: {
      file_name: "opencanary_capture_0x3f.pcap",
      file_type: "tcpdump capture file (little-endian)",
      file_size: 92160,
      md5: "b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5",
      sha1: "c6d8e2f4a6b8c2d4e6f8a2b4c6d8e2f4a6b8c2d4",
      sha256:
        "d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9",
      ssdeep: "1536:xyz789abc012def345ghi678:jkl901mno234",
      strings_of_interest: [
        "SSH-2.0-OpenSSH_8.2p1",
        "root",
        "admin",
        "USER anonymous",
      ],
      yara_matches: [
        {
          rule: "SUSP_SSH_Brute_Force_Pattern",
          description: "Repeated SSH auth failures",
          severity: "medium",
        },
      ],
    },
    dynamic: {
      duration_seconds: 60,
      vm_os: "Ubuntu 22.04 LTS",
      network_calls: [
        {
          protocol: "TCP",
          dst_ip: "192.168.1.10",
          dst_port: 22,
          bytes_sent: 2048,
          bytes_recv: 1024,
        },
        {
          protocol: "TCP",
          dst_ip: "192.168.1.10",
          dst_port: 21,
          bytes_sent: 512,
          bytes_recv: 256,
        },
      ],
      process_tree: {
        pid: 1001,
        ppid: 0,
        name: "tcpdump",
        cmd: "tcpdump -r opencanary_capture_0x3f.pcap",
        suspicious: false,
        children: [],
      },
      dropped_files: [],
      registry_keys: [],
      mutexes: [],
    },
    iocs: [
      {
        value: "203.0.113.88",
        ioc_type: "ip",
        context: "SSH brute force source",
        threat_score: 71,
      },
      {
        value:
          "d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9",
        ioc_type: "hash",
        context: "SHA256 of PCAP",
        threat_score: 42,
      },
    ],
  },
];

/* ── Helpers ── */
function fmtBytes(b: number): string {
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1048576).toFixed(2)} MB`;
}

function fmtDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function truncHash(h: string, n = 16): string {
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-6)}` : h;
}

/* ── Sub-components ── */

function VerdictBadge({
  verdict,
  score,
}: {
  verdict: SandboxReport["verdict"];
  score: number;
}) {
  const cfg = {
    malicious: {
      color: "var(--danger)",
      bg: "rgba(224,60,82,0.08)",
      border: "rgba(224,60,82,0.25)",
      label: "MALICIOUS",
    },
    suspicious: {
      color: "var(--warn)",
      bg: "rgba(212,134,10,0.08)",
      border: "rgba(212,134,10,0.25)",
      label: "SUSPICIOUS",
    },
    clean: {
      color: "var(--accent)",
      bg: "rgba(0,212,232,0.06)",
      border: "rgba(0,212,232,0.2)",
      label: "CLEAN",
    },
  }[verdict];

  return (
    <div
      className="sbx-verdict"
      style={{ color: cfg.color, background: cfg.bg, borderColor: cfg.border }}
    >
      <span className="sbx-verdict-label">{cfg.label}</span>
      <span className="sbx-verdict-score">
        {score.toFixed(1)}
        <span className="sbx-verdict-max">/10</span>
      </span>
    </div>
  );
}

function ScoreBar({ score }: { score: number }) {
  const pct = (score / 10) * 100;
  const color =
    score >= 7 ? "var(--danger)" : score >= 4 ? "var(--warn)" : "var(--accent)";
  return (
    <div className="sbx-scorebar-track">
      <div
        className="sbx-scorebar-fill"
        style={{
          width: `${pct}%`,
          background: `linear-gradient(90deg, ${color}88, ${color})`,
        }}
      />
    </div>
  );
}

function SectionHeader({
  icon,
  label,
  count,
}: {
  icon: React.ReactNode;
  label: string;
  count?: number;
}) {
  return (
    <div className="sbx-section-head">
      <span className="sbx-section-icon">{icon}</span>
      <span className="sbx-section-label">{label}</span>
      {count !== undefined && (
        <span className="sbx-section-count">{count}</span>
      )}
    </div>
  );
}

function EntropyBar({ entropy }: { entropy: number }) {
  const pct = (entropy / 8) * 100;
  const color =
    entropy > 7.5
      ? "var(--danger)"
      : entropy > 6.5
        ? "var(--warn)"
        : "var(--text-muted)";
  return (
    <div className="sbx-entropy-wrap">
      <div className="sbx-entropy-track">
        <div
          className="sbx-entropy-fill"
          style={{ width: `${pct}%`, background: color }}
        />
      </div>
      <span className="sbx-entropy-val" style={{ color }}>
        {entropy.toFixed(2)}
      </span>
    </div>
  );
}

function YaraBadge({ severity }: { severity: "high" | "medium" | "low" }) {
  const c = {
    high: "var(--danger)",
    medium: "var(--warn)",
    low: "var(--text-muted)",
  }[severity];
  return (
    <span className="sbx-yara-sev" style={{ color: c, borderColor: `${c}33` }}>
      {severity}
    </span>
  );
}

function IOCTypeBadge({ type }: { type: IOC["ioc_type"] }) {
  const cfg: Record<IOC["ioc_type"], { color: string; label: string }> = {
    ip: { color: "var(--danger)", label: "IP" },
    domain: { color: "var(--warn)", label: "DOMAIN" },
    hash: { color: "var(--info)", label: "HASH" },
    url: { color: "var(--warn)", label: "URL" },
    mutex: { color: "var(--accent)", label: "MUTEX" },
  };
  const { color, label } = cfg[type];
  return (
    <span className="sbx-ioc-type" style={{ color, borderColor: `${color}33` }}>
      {label}
    </span>
  );
}

function ThreatScorePill({ score }: { score: number }) {
  const color =
    score >= 80
      ? "var(--danger)"
      : score >= 50
        ? "var(--warn)"
        : "var(--text-muted)";
  return (
    <span
      className="sbx-threat-score"
      style={{ color, borderColor: `${color}33` }}
    >
      {score}
    </span>
  );
}

function ProcessTree({
  node,
  depth = 0,
}: {
  node: ProcessNode;
  depth?: number;
}) {
  return (
    <div className="sbx-proc-node" style={{ marginLeft: depth * 20 }}>
      <div className={`sbx-proc-row ${node.suspicious ? "sbx-proc-sus" : ""}`}>
        {depth > 0 && <span className="sbx-proc-branch">└─</span>}
        <span className="sbx-proc-pid">{node.pid}</span>
        <span
          className="sbx-proc-name"
          style={{
            color: node.suspicious ? "var(--danger)" : "var(--text-head)",
          }}
        >
          {node.name}
        </span>
        {node.suspicious && <span className="sbx-proc-flag">⚑ suspicious</span>}
        <span className="sbx-proc-cmd">
          {node.cmd.length > 60 ? node.cmd.slice(0, 60) + "…" : node.cmd}
        </span>
      </div>
      {node.children?.map((child) => (
        <ProcessTree key={child.pid} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}

/* ── Static Analysis Panel ── */
function StaticPanel({ data }: { data: StaticAnalysis }) {
  return (
    <div className="sbx-panel">
      <SectionHeader
        icon={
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
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
            <polyline points="14 2 14 8 20 8" />
          </svg>
        }
        label="Static Analysis"
      />

      {/* file info */}
      <div className="sbx-kv-grid">
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">File</span>
          <span className="sbx-kv-val">{data.file_name}</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">Type</span>
          <span className="sbx-kv-val">{data.file_type}</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">Size</span>
          <span className="sbx-kv-val">{fmtBytes(data.file_size)}</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">MD5</span>
          <span className="sbx-kv-val sbx-mono">{truncHash(data.md5)}</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">SHA1</span>
          <span className="sbx-kv-val sbx-mono">{truncHash(data.sha1)}</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">SHA256</span>
          <span className="sbx-kv-val sbx-mono">
            {truncHash(data.sha256, 20)}
          </span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">SSDeep</span>
          <span className="sbx-kv-val sbx-mono">
            {truncHash(data.ssdeep, 20)}
          </span>
        </div>
      </div>

      {/* PE info */}
      {data.pe_info && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">PE Info</p>
          <div className="sbx-kv-grid">
            <div className="sbx-kv-row">
              <span className="sbx-kv-key">Compiled</span>
              <span className="sbx-kv-val">
                {fmtDate(data.pe_info.compile_time)}
              </span>
            </div>
            <div className="sbx-kv-row">
              <span className="sbx-kv-key">Entry Point</span>
              <span className="sbx-kv-val sbx-mono">
                {data.pe_info.entry_point}
              </span>
            </div>
          </div>

          {/* sections */}
          <div className="sbx-table-wrap">
            <div className="sbx-table-head sbx-sec-grid">
              <span>Section</span>
              <span>Virtual Size</span>
              <span>Entropy</span>
            </div>
            {data.pe_info.sections.map((s) => (
              <div key={s.name} className="sbx-table-row sbx-sec-grid">
                <span
                  className="sbx-mono"
                  style={{
                    color:
                      s.entropy > 7.5 ? "var(--danger)" : "var(--text-head)",
                  }}
                >
                  {s.name}
                </span>
                <span className="sbx-mono">{fmtBytes(s.virtual_size)}</span>
                <EntropyBar entropy={s.entropy} />
              </div>
            ))}
          </div>

          {/* imports */}
          <p className="sbx-sub-label" style={{ marginTop: 14 }}>
            Imports
          </p>
          <div className="sbx-imports">
            {data.pe_info.imports.map((imp) => (
              <div key={imp.dll} className="sbx-import-row">
                <span className="sbx-import-dll">{imp.dll}</span>
                <div className="sbx-import-fns">
                  {imp.functions.map((fn) => (
                    <span key={fn} className="sbx-import-fn">
                      {fn}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {/* YARA matches */}
      {data.yara_matches.length > 0 && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">
            YARA Matches{" "}
            <span className="sbx-sub-count">{data.yara_matches.length}</span>
          </p>
          <div className="sbx-yara-list">
            {data.yara_matches.map((m) => (
              <div key={m.rule} className="sbx-yara-row">
                <div className="sbx-yara-top">
                  <span className="sbx-yara-rule">{m.rule}</span>
                  <YaraBadge severity={m.severity} />
                </div>
                <span className="sbx-yara-desc">{m.description}</span>
              </div>
            ))}
          </div>
        </>
      )}

      {/* strings */}
      {data.strings_of_interest.length > 0 && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">
            Strings of Interest{" "}
            <span className="sbx-sub-count">
              {data.strings_of_interest.length}
            </span>
          </p>
          <div className="sbx-strings">
            {data.strings_of_interest.map((s, i) => (
              <span key={i} className="sbx-string-item">
                {s}
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/* ── Dynamic Analysis Panel ── */
function DynamicPanel({ data }: { data: DynamicAnalysis }) {
  const PROTO_COLORS: Record<string, string> = {
    HTTP: "var(--warn)",
    HTTPS: "var(--accent)",
    DNS: "var(--info)",
    TCP: "var(--text-muted)",
    UDP: "var(--warn)",
  };

  return (
    <div className="sbx-panel">
      <SectionHeader
        icon={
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
            <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
          </svg>
        }
        label="Dynamic Analysis"
      />

      <div className="sbx-kv-grid">
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">Duration</span>
          <span className="sbx-kv-val">{data.duration_seconds}s</span>
        </div>
        <div className="sbx-kv-row">
          <span className="sbx-kv-key">VM OS</span>
          <span className="sbx-kv-val">{data.vm_os}</span>
        </div>
      </div>

      {/* network calls */}
      <div className="sbx-divider" />
      <p className="sbx-sub-label">
        Network Activity{" "}
        <span className="sbx-sub-count">{data.network_calls.length}</span>
      </p>
      <div className="sbx-table-wrap">
        <div className="sbx-table-head sbx-net-grid">
          <span>Proto</span>
          <span>Destination</span>
          <span>Port</span>
          <span>Sent</span>
          <span>Recv</span>
        </div>
        {data.network_calls.map((nc, i) => (
          <div key={i} className="sbx-table-row sbx-net-grid">
            <span
              className="sbx-mono"
              style={{
                color: PROTO_COLORS[nc.protocol] ?? "var(--text-muted)",
              }}
            >
              {nc.protocol}
            </span>
            <span className="sbx-mono sbx-net-host">
              {nc.hostname ?? nc.dst_ip}
            </span>
            <span className="sbx-mono" style={{ color: "var(--text-muted)" }}>
              {nc.dst_port}
            </span>
            <span className="sbx-mono" style={{ color: "var(--text-soft)" }}>
              {fmtBytes(nc.bytes_sent)}
            </span>
            <span className="sbx-mono" style={{ color: "var(--text-soft)" }}>
              {fmtBytes(nc.bytes_recv)}
            </span>
          </div>
        ))}
      </div>

      {/* process tree */}
      <div className="sbx-divider" />
      <p className="sbx-sub-label">Process Tree</p>
      <div className="sbx-proc-tree">
        <ProcessTree node={data.process_tree} />
      </div>

      {/* dropped files */}
      {data.dropped_files.length > 0 && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">
            Dropped Files{" "}
            <span className="sbx-sub-count">{data.dropped_files.length}</span>
          </p>
          <div className="sbx-table-wrap">
            <div className="sbx-table-head sbx-drop-grid">
              <span>Name</span>
              <span>Path</span>
              <span>SHA256</span>
            </div>
            {data.dropped_files.map((f) => (
              <div key={f.sha256} className="sbx-table-row sbx-drop-grid">
                <span
                  className="sbx-mono"
                  style={{
                    color: f.suspicious ? "var(--danger)" : "var(--text-head)",
                  }}
                >
                  {f.suspicious && "⚑ "}
                  {f.name}
                </span>
                <span className="sbx-mono sbx-drop-path">{f.path}</span>
                <span
                  className="sbx-mono"
                  style={{ color: "var(--text-muted)" }}
                >
                  {truncHash(f.sha256)}
                </span>
              </div>
            ))}
          </div>
        </>
      )}

      {/* registry */}
      {data.registry_keys.length > 0 && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">
            Registry Operations{" "}
            <span className="sbx-sub-count">{data.registry_keys.length}</span>
          </p>
          <div className="sbx-registry">
            {data.registry_keys.map((r, i) => {
              const c = {
                write: "var(--danger)",
                read: "var(--text-muted)",
                delete: "var(--warn)",
              }[r.action];
              return (
                <div key={i} className="sbx-reg-row">
                  <span
                    className="sbx-reg-action"
                    style={{ color: c, borderColor: `${c}33` }}
                  >
                    {r.action}
                  </span>
                  <span className="sbx-reg-key">{r.key}</span>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* mutexes */}
      {data.mutexes.length > 0 && (
        <>
          <div className="sbx-divider" />
          <p className="sbx-sub-label">
            Mutexes <span className="sbx-sub-count">{data.mutexes.length}</span>
          </p>
          <div className="sbx-strings">
            {data.mutexes.map((m, i) => (
              <span
                key={i}
                className="sbx-string-item"
                style={{
                  color: "var(--accent)",
                  borderColor: "rgba(6,182,212,0.2)",
                }}
              >
                {m}
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/* ── IOC Panel ── */
function IOCPanel({ iocs }: { iocs: IOC[] }) {
  return (
    <div className="sbx-panel">
      <SectionHeader
        icon={
          <svg
            width="13"
            height="13"
            viewBox="0 0 24 24"
            fill="none"
            stroke="var(--info)"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
        }
        label="Indicators of Compromise"
        count={iocs.length}
      />
      <div className="sbx-ioc-list">
        {iocs.map((ioc, i) => (
          <div key={i} className="sbx-ioc-row">
            <IOCTypeBadge type={ioc.ioc_type} />
            <span className="sbx-ioc-val sbx-mono">
              {ioc.value.length > 55 ? ioc.value.slice(0, 55) + "…" : ioc.value}
            </span>
            <span className="sbx-ioc-ctx">{ioc.context}</span>
            <ThreatScorePill score={ioc.threat_score} />
          </div>
        ))}
      </div>
    </div>
  );
}

/* ── Report selector row ── */
function ReportTab({
  report,
  active,
  onClick,
}: {
  report: SandboxReport;
  active: boolean;
  onClick: () => void;
}) {
  const verdictColor = {
    malicious: "var(--danger)",
    suspicious: "var(--warn)",
    clean: "var(--accent)",
  }[report.verdict];
  return (
    <button
      className={`sbx-tab ${active ? "sbx-tab-active" : ""}`}
      onClick={onClick}
    >
      <div className="sbx-tab-top">
        <span className="sbx-tab-name">{report.file_name}</span>
        <span className="sbx-tab-score" style={{ color: verdictColor }}>
          {report.score.toFixed(1)}
        </span>
      </div>
      <div className="sbx-tab-bottom">
        <span className="sbx-tab-verdict" style={{ color: verdictColor }}>
          {report.verdict}
        </span>
        <span className="sbx-tab-time">{fmtDate(report.submitted_at)}</span>
      </div>
      <ScoreBar score={report.score} />
    </button>
  );
}

/* ── Main page ── */
export function SandboxPage() {
  // Cuckoo sandbox API endpoint not yet implemented in backend.
  // When ready: replace with useEffect fetching GET /sandbox/reports
  const reports = IS_MOCK_AUTH ? MOCK_REPORTS : MOCK_REPORTS; // always show mock until backend is live
  const [activeId, setActiveId] = useState(reports[0]?.id ?? "");
  const [activeTab, setActiveTab] = useState<"static" | "dynamic" | "iocs">(
    "static",
  );

  const report = reports.find((r) => r.id === activeId);

  return (
    <>
      <style>{CSS}</style>
      <div className="sbx-root">
        {/* header */}
        <div className="sbx-header">
          <div>
            <h1 className="sbx-title">Sandbox</h1>
            <p className="sbx-sub">
              Cuckoo malware analysis · static · dynamic · IOCs
            </p>
          </div>
          <div className="sbx-header-right">
            <span className="sbx-demo-badge">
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
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="8" x2="12" y2="12" />
                <line x1="12" y1="16" x2="12.01" y2="16" />
              </svg>
              Demo data — Cuckoo backend pending integration
            </span>
            {report && (
              <VerdictBadge verdict={report.verdict} score={report.score} />
            )}
          </div>
        </div>

        {/* report tabs */}
        {reports.length > 0 ? (
          <>
            <div className="sbx-tabs">
              {reports.map((r) => (
                <ReportTab
                  key={r.id}
                  report={r}
                  active={r.id === activeId}
                  onClick={() => {
                    setActiveId(r.id);
                    setActiveTab("static");
                  }}
                />
              ))}
            </div>

            {/* analysis nav */}
            <div className="sbx-nav">
              {(["static", "dynamic", "iocs"] as const).map((tab) => (
                <button
                  key={tab}
                  className={`sbx-nav-btn ${activeTab === tab ? "sbx-nav-active" : ""}`}
                  onClick={() => setActiveTab(tab)}
                >
                  {tab === "static" && "Static Analysis"}
                  {tab === "dynamic" && "Dynamic Analysis"}
                  {tab === "iocs" && `IOCs (${report?.iocs.length ?? 0})`}
                </button>
              ))}
            </div>

            {/* panel */}
            {report && (
              <>
                {activeTab === "static" && <StaticPanel data={report.static} />}
                {activeTab === "dynamic" && (
                  <DynamicPanel data={report.dynamic} />
                )}
                {activeTab === "iocs" && <IOCPanel iocs={report.iocs} />}
              </>
            )}
          </>
        ) : (
          <div className="sbx-empty">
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
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
              <polyline points="14 2 14 8 20 8" />
            </svg>
            No sandbox reports yet
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
.sbx-root {
  padding: clamp(20px, 2vw, 32px);
  background: var(--bg-base); min-height: 100%;
  display: flex; flex-direction: column; gap: 16px;
  box-sizing: border-box;
}
.sbx-header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.sbx-demo-badge {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 12px; letter-spacing: 0.06em;
  color: var(--warn); background: rgba(212,134,10,0.07);
  border: 1px solid rgba(212,134,10,0.25); border-radius: 2px;
  padding: 3px 9px;
}

/* header */
.sbx-header {
  display: flex; align-items: flex-start;
  justify-content: space-between; flex-wrap: wrap; gap: 12px;
}
.sbx-title {
  font-family: var(--font-sans);
  font-size: clamp(22px, 2vw, 30px); font-weight: 700;
  color: var(--text-head); margin: 0; letter-spacing: -0.02em;
}
.sbx-sub {
  font-family: var(--font-mono);
  font-size: 14px; letter-spacing: 0.06em;
  text-transform: uppercase; color: var(--text-soft); margin: 4px 0 0;
}

/* verdict */
.sbx-verdict {
  display: flex; align-items: center; gap: 12px;
  padding: 8px 16px; border: 1px solid; border-radius: 2px;
}
.sbx-verdict-label {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; letter-spacing: 0.08em;
}
.sbx-verdict-score {
  font-family: var(--font-sans); font-size: 22px; font-weight: 700;
}
.sbx-verdict-max {
  font-size: 14px; opacity: 0.5; margin-left: 2px;
}

/* score bar */
.sbx-scorebar-track {
  height: 3px; background: var(--border-subtle); border-radius: 2px;
  overflow: hidden; margin-top: 8px;
}
.sbx-scorebar-fill {
  height: 100%; border-radius: 2px;
  transition: width 0.6s ease;
}

/* tabs (report selector) */
.sbx-tabs {
  display: flex; gap: 8px; flex-wrap: wrap;
}
.sbx-tab {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 12px 16px; cursor: pointer; text-align: left;
  min-width: 220px; flex: 1; max-width: 340px;
  transition: border-color 0.2s, background 0.2s;
  display: flex; flex-direction: column; gap: 4px;
}
.sbx-tab:hover { border-color: var(--text-soft); background: var(--bg-raised); }
.sbx-tab-active { border-color: rgba(0,212,232,0.35) !important; background: rgba(0,212,232,0.03) !important; }
.sbx-tab-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.sbx-tab-name {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; color: var(--text-head);
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.sbx-tab-score {
  font-family: var(--font-sans); font-size: 16px; font-weight: 700; flex-shrink: 0;
}
.sbx-tab-bottom { display: flex; align-items: center; justify-content: space-between; }
.sbx-tab-verdict {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.12em; text-transform: uppercase;
}
.sbx-tab-time {
  font-family: var(--font-mono); font-size: 14px; color: var(--text-soft);
}

/* analysis nav */
.sbx-nav {
  display: flex; gap: 2px; border-bottom: 1px solid var(--border-subtle);
}
.sbx-nav-btn {
  background: none; border: none; border-bottom: 2px solid transparent;
  padding: 8px 16px; margin-bottom: -1px; cursor: pointer;
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--text-muted);
  transition: color 0.2s, border-color 0.2s;
}
.sbx-nav-btn:hover { color: var(--text-head); }
.sbx-nav-active { color: var(--accent) !important; border-bottom-color: var(--accent) !important; }

/* panel */
.sbx-panel {
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 20px; display: flex; flex-direction: column; gap: 12px;
  animation: sbFadeIn 0.2s ease both;
}
@keyframes sbFadeIn { from{opacity:0;transform:translateY(4px)} to{opacity:1;transform:translateY(0)} }

.sbx-section-head {
  display: flex; align-items: center; gap: 8px;
  padding-bottom: 12px; border-bottom: 1px solid var(--border-subtle);
}
.sbx-section-icon { display: flex; align-items: center; }
.sbx-section-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-muted);
}
.sbx-section-count {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-soft); border: 1px solid var(--border-subtle);
  padding: 1px 6px; border-radius: 2px;
}

.sbx-divider { height: 1px; background: var(--border-subtle); margin: 4px 0; }

.sbx-sub-label {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
  margin: 0;
}
.sbx-sub-count {
  display: inline-block; margin-left: 6px;
  border: 1px solid var(--border-subtle); padding: 0 5px; border-radius: 2px; color: var(--text-soft);
}

/* kv grid */
.sbx-kv-grid { display: flex; flex-direction: column; gap: 6px; }
.sbx-kv-row {
  display: flex; align-items: baseline; gap: 12px;
  font-family: var(--font-mono); font-size: 14px;
}
.sbx-kv-key {
  min-width: 90px; color: var(--text-soft); letter-spacing: 0.08em;
  text-transform: uppercase; font-size: 14px; flex-shrink: 0;
}
.sbx-kv-val { color: var(--text-head); word-break: break-all; }
.sbx-mono { font-family: var(--font-mono); }

/* table */
.sbx-table-wrap {
  border: 1px solid var(--border-subtle); border-radius: 2px; overflow: hidden;
  font-family: var(--font-mono); font-size: 14px;
}
.sbx-table-head {
  display: grid; gap: 12px; padding: 7px 12px;
  background: var(--bg-raised);
  font-size: 14px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-soft);
  border-bottom: 1px solid var(--border-subtle);
}
.sbx-table-row {
  display: grid; gap: 12px; padding: 9px 12px;
  border-bottom: 1px solid rgba(30,42,69,0.4);
  transition: background 0.15s; align-items: center;
}
.sbx-table-row:last-child { border-bottom: none; }
.sbx-table-row:hover { background: rgba(0,212,232,0.02); }

/* PE sections grid */
.sbx-sec-grid { grid-template-columns: 80px 100px 1fr; }

/* network grid */
.sbx-net-grid { grid-template-columns: 60px 1fr 60px 70px 70px; }
.sbx-net-host { color: var(--text-head); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* dropped files grid */
.sbx-drop-grid { grid-template-columns: 160px 1fr 140px; }
.sbx-drop-path { color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* entropy */
.sbx-entropy-wrap { display: flex; align-items: center; gap: 8px; }
.sbx-entropy-track { flex: 1; height: 4px; background: var(--border-subtle); border-radius: 2px; overflow: hidden; }
.sbx-entropy-fill { height: 100%; border-radius: 2px; }
.sbx-entropy-val { font-size: 14px; min-width: 32px; text-align: right; flex-shrink: 0; }

/* imports */
.sbx-imports { display: flex; flex-direction: column; gap: 8px; }
.sbx-import-row {
  display: flex; align-items: flex-start; gap: 12px;
  background: var(--bg-raised); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 10px 12px;
}
.sbx-import-dll {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--warn); font-weight: 700; min-width: 140px; flex-shrink: 0;
}
.sbx-import-fns { display: flex; flex-wrap: wrap; gap: 6px; }
.sbx-import-fn {
  font-family: var(--font-mono); font-size: 14px;
  color: "var(--danger)"; background: rgba(224,60,82,0.06);
  border: 1px solid rgba(224,60,82,0.15); border-radius: 2px;
  padding: 2px 7px; color: var(--danger);
}

/* YARA */
.sbx-yara-list { display: flex; flex-direction: column; gap: 8px; }
.sbx-yara-row {
  background: rgba(224,60,82,0.03); border: 1px solid rgba(224,60,82,0.1);
  border-radius: 2px; padding: 10px 14px; display: flex; flex-direction: column; gap: 4px;
}
.sbx-yara-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.sbx-yara-rule {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; color: var(--text-head);
}
.sbx-yara-sev {
  font-family: var(--font-mono); font-size: 14px;
  letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.sbx-yara-desc {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); letter-spacing: 0.02em;
}

/* strings */
.sbx-strings { display: flex; flex-wrap: wrap; gap: 6px; }
.sbx-string-item {
  font-family: var(--font-mono); font-size: 14px;
  color: "var(--text-muted)"; background: var(--bg-raised);
  border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 3px 8px; color: var(--text-muted);
  word-break: break-all;
}

/* process tree */
.sbx-proc-tree {
  background: var(--bg-raised); border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 12px; display: flex; flex-direction: column; gap: 4px;
  font-family: var(--font-mono);
}
.sbx-proc-row {
  display: flex; align-items: center; gap: 8px;
  padding: 4px 6px; border-radius: 2px; flex-wrap: wrap;
}
.sbx-proc-row.sbx-proc-sus { background: rgba(224,60,82,0.04); }
.sbx-proc-branch { color: var(--border-subtle); flex-shrink: 0; font-size: 14px; }
.sbx-proc-pid {
  font-size: 14px; color: var(--text-soft); min-width: 36px; flex-shrink: 0;
}
.sbx-proc-name { font-size: 14px; font-weight: 700; flex-shrink: 0; }
.sbx-proc-flag {
  font-size: 14px; color: var(--danger); letter-spacing: 0.06em;
  border: 1px solid rgba(224,60,82,0.2); padding: 1px 6px; border-radius: 2px; flex-shrink: 0;
}
.sbx-proc-cmd {
  font-size: 14px; color: var(--text-soft); flex: 1; word-break: break-all;
}

/* registry */
.sbx-registry { display: flex; flex-direction: column; gap: 6px; }
.sbx-reg-row { display: flex; align-items: center; gap: 10px; }
.sbx-reg-action {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0; min-width: 52px; text-align: center;
}
.sbx-reg-key {
  font-family: var(--font-mono); font-size: 14px;
  color: "var(--text-muted)"; color: var(--text-muted); word-break: break-all;
}

/* IOC list */
.sbx-ioc-list { display: flex; flex-direction: column; gap: 8px; }
.sbx-ioc-row {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 9px 12px; background: var(--bg-raised);
  border: 1px solid var(--border-subtle); border-radius: 2px;
  transition: border-color 0.15s;
}
.sbx-ioc-row:hover { border-color: var(--text-soft); }
.sbx-ioc-type {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase;
  padding: 2px 6px; border-radius: 2px; border: 1px solid; flex-shrink: 0;
}
.sbx-ioc-val {
  font-size: 14px; color: var(--text-head); flex: 1; min-width: 0;
  word-break: break-all;
}
.sbx-ioc-ctx {
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-muted); flex-shrink: 0;
}
.sbx-threat-score {
  font-family: var(--font-mono); font-size: 14px;
  font-weight: 700; padding: 2px 8px; border-radius: 2px;
  border: 1px solid; flex-shrink: 0;
}

/* empty */
.sbx-empty {
  display: flex; flex-direction: column; align-items: center; gap: 16px;
  padding: 60px 20px; justify-content: center;
  font-family: var(--font-mono); font-size: 14px;
  color: var(--text-soft); letter-spacing: 0.05em;
}

@media (max-width: 768px) {
  .sbx-net-grid  { grid-template-columns: 50px 1fr 50px; }
  .sbx-net-grid span:nth-child(4),
  .sbx-net-grid span:nth-child(5) { display: none; }
  .sbx-drop-grid { grid-template-columns: 140px 1fr; }
  .sbx-drop-grid span:nth-child(3) { display: none; }
  .sbx-sec-grid  { grid-template-columns: 70px 1fr; }
  .sbx-sec-grid span:nth-child(2) { display: none; }
}
`;
