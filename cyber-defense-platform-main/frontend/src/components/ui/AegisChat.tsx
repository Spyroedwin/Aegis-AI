// src/components/ui/AegisChat.tsx
// AEGIS-AI sidebar — reads live page data, powered by Anthropic API (mock) or llama3.2 (prod)
import { useEffect, useRef, useState, useCallback } from "react";
import { BASE_URL, authHeaders } from "../../api/apiClient";
import { IS_MOCK_AUTH } from "../../api/mockAuth";
import {
  useAegisChat,
  type AlertContext,
  type PageSnapshot,
} from "../../context/AegisChatContext";

// ─── Types ────────────────────────────────────────────────────────────────────
interface Message {
  role: "user" | "assistant";
  content: string;
  ts: string;
}
interface Session {
  id: string;
  title: string;
  messages: Message[];
  createdAt: string;
  updatedAt: string;
}

// ─── Storage ──────────────────────────────────────────────────────────────────
const STORAGE_KEY = "aegis_chat_sessions";
const ACTIVE_KEY = "aegis_chat_active";

function loadSessions(): Session[] {
  try {
    return JSON.parse(sessionStorage.getItem(STORAGE_KEY) || "[]");
  } catch {
    return [];
  }
}
function saveSessions(s: Session[]) {
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(s));
  } catch {}
}
function loadActiveId(): string | null {
  return sessionStorage.getItem(ACTIVE_KEY);
}
function saveActiveId(id: string | null) {
  if (id) sessionStorage.setItem(ACTIVE_KEY, id);
  else sessionStorage.removeItem(ACTIVE_KEY);
}
function makeId() {
  return Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
}
function nowTime() {
  return new Date().toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}
function nowISO() {
  return new Date().toISOString();
}
function sessionTitle(msgs: Message[]): string {
  const f = msgs.find((m) => m.role === "user");
  if (!f) return "New session";
  return f.content.slice(0, 46) + (f.content.length > 46 ? "…" : "");
}
function relTime(iso: string): string {
  const d = Date.now() - new Date(iso).getTime();
  const m = Math.floor(d / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  return h < 24 ? `${h}h ago` : `${Math.floor(h / 24)}d ago`;
}

// ─── System prompt ────────────────────────────────────────────────────────────
function buildSystemPrompt(alertCtx: AlertContext, snap: PageSnapshot): string {
  let sys = `You are AEGIS-AI, an expert cybersecurity analyst built into the AEGIS Autonomous Cyber Defense Platform. You are sharp, concise, and highly technical — but you also hold natural conversations when the user just wants to chat. Adapt your tone to the question: technical for threat analysis, friendly and direct for casual conversation.

Platform stack: XGBoost attack classifier, Isolation Forest anomaly detection, Q-learning RL agent for autonomous response, Suricata IDS, Wazuh SIEM, Cuckoo sandbox.

You have web search capability. Use it proactively when:
- User asks about a CVE, malware family, threat actor, or IP reputation
- User asks "what's happening", "latest threats", or anything needing current info
- You need to enrich an alert with real-world threat intelligence
Search first, then answer with grounded facts. Always prefer live data over assumptions.`;

  if (snap.pageName) {
    sys += `\n\nUSER IS CURRENTLY ON: ${snap.pageName} page.`;
  }

  if (snap.incidents && snap.incidents.length > 0) {
    const open = snap.incidents.filter((i) => i.status === "open");
    const critical = snap.incidents.filter((i) => i.severity === "critical");
    const investigating = snap.incidents.filter(
      (i) => i.status === "investigating",
    );
    sys += `\n\n━━ LIVE INCIDENTS (${snap.incidents.length} total) ━━
Status: ${open.length} open, ${investigating.length} investigating, ${snap.incidents.filter((i) => i.status === "resolved").length} resolved
Severity: ${critical.length} critical, ${snap.incidents.filter((i) => i.severity === "high").length} high`;
    snap.incidents.slice(0, 10).forEach((inc, idx) => {
      sys += `\n${idx + 1}. [${inc.severity.toUpperCase()}/${inc.status}] ${inc.title} — ${inc.alert_ids.length} alert(s)`;
    });
    if (snap.incidents.length > 10)
      sys += `\n   ...and ${snap.incidents.length - 10} more`;
  }

  if (snap.alerts && snap.alerts.length > 0) {
    const bySev = { critical: 0, high: 0, medium: 0, low: 0 } as Record<
      string,
      number
    >;
    const byType: Record<string, number> = {};
    snap.alerts.forEach((a) => {
      bySev[a.severity] = (bySev[a.severity] ?? 0) + 1;
      byType[a.type] = (byType[a.type] ?? 0) + 1;
    });
    const topTypes = Object.entries(byType)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([t, n]) => `${t}×${n}`)
      .join(", ");
    sys += `\n\n━━ LIVE ALERTS (${snap.alerts.length} total) ━━
Severity: ${bySev.critical ?? 0} critical, ${bySev.high ?? 0} high, ${bySev.medium ?? 0} medium
Top types: ${topTypes}
Recent 8:`;
    snap.alerts.slice(0, 8).forEach((a) => {
      sys += `\n- [${a.severity}] ${a.type} | ${a.src_ip}→${a.dst_ip} | ${Math.round((a.confidence ?? 0) * 100)}% | ${a.mitre_tactic ?? "-"}`;
    });
  }

  if (snap.hitlQueue && snap.hitlQueue.length > 0) {
    sys += `\n\n━━ HITL QUEUE (${snap.hitlQueue.length} awaiting approval) ━━`;
    snap.hitlQueue.forEach((h) => {
      sys += `\n- ${h.action} on ${h.target} — risk ${Math.round(h.risk_score * 100)}/100`;
    });
  }

  if (alertCtx.latestAlert) {
    const a = alertCtx.latestAlert;
    sys += `\n\n━━ SELECTED ALERT (user clicked — focus here) ━━
Type: ${a.type} | Severity: ${a.severity} | Confidence: ${Math.round((a.confidence ?? 0) * 100)}%
Route: ${a.src_ip} → ${a.dst_ip}
MITRE: ${a.mitre_tactic ?? "not mapped"} | Rule: ${a.rule_triggered ?? "none"}${a.description ? `\nDescription: ${a.description}` : ""}`;
  }

  if (alertCtx.latestAction) {
    sys += `\n\n━━ QUEUED ACTION ━━\n${alertCtx.latestAction} (risk: ${alertCtx.latestRiskScore !== null ? Math.round(alertCtx.latestRiskScore * 100) : "?"}%)`;
  }

  return sys;
}

// ─── Web search tool definition ───────────────────────────────────────────────
const WEB_SEARCH_TOOL = {
  type: "web_search_20250305",
  name: "web_search",
};

// ─── Anthropic API call with web search agentic loop ─────────────────────────
async function callAnthropicAPI(
  message: string,
  history: Message[],
  systemPrompt: string,
  onStatusChange?: (s: string) => void,
): Promise<string> {
  const apiMessages: Array<{ role: "user" | "assistant"; content: unknown }> = [
    ...history.slice(-10).map((m) => ({
      role: m.role as "user" | "assistant",
      content: m.content,
    })),
    { role: "user" as const, content: message },
  ];

  // Agentic loop — keeps going while model wants to search
  for (let turn = 0; turn < 6; turn++) {
    const response = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "claude-sonnet-4-20250514",
        max_tokens: 1500,
        system: systemPrompt,
        tools: [WEB_SEARCH_TOOL],
        messages: apiMessages,
      }),
    });

    if (!response.ok) {
      const err = await response.text();
      throw new Error(`Anthropic API ${response.status}: ${err}`);
    }

    const data = await response.json();
    const hasToolUse = data.content?.some(
      (b: { type: string }) => b.type === "tool_use",
    );

    // Done — extract final text
    if (data.stop_reason === "end_turn" || !hasToolUse) {
      const textBlock = data.content?.find(
        (b: { type: string }) => b.type === "text",
      );
      return textBlock?.text ?? "No response.";
    }

    // Model wants to search — add its turn to messages
    apiMessages.push({ role: "assistant", content: data.content });

    // Collect tool_result blocks for each tool_use
    const toolResults: Array<{
      type: "tool_result";
      tool_use_id: string;
      content: string;
    }> = [];
    for (const block of data.content as Array<{
      type: string;
      name?: string;
      id: string;
      input?: { query?: string };
    }>) {
      if (block.type !== "tool_use") continue;
      if (block.name === "web_search") {
        onStatusChange?.(`Searching: "${block.input?.query ?? "..."}"`);
      }
      // web_search is server-side — Anthropic handles the actual search.
      // We just return an empty tool_result and let it continue.
      toolResults.push({
        type: "tool_result",
        tool_use_id: block.id,
        content: "",
      });
    }

    if (toolResults.length > 0) {
      apiMessages.push({ role: "user", content: toolResults });
      onStatusChange?.("Analyzing results…");
    }
  }

  return "Search loop limit reached.";
}

// ─── Production backend call ──────────────────────────────────────────────────
async function callBackend(
  message: string,
  history: Message[],
  systemPrompt: string,
  liveContext: Record<string, unknown>,
  onStatusChange?: (s: string) => void,
): Promise<string> {
  onStatusChange?.("Thinking…");
  const res = await fetch(`${BASE_URL}/ai/chat`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({
      message,
      history: history
        .slice(-8)
        .map((m) => ({ role: m.role, content: m.content })),
      system_prompt: systemPrompt,
      // Structured live context — backend uses this for grounded answers.
      // Old backends that don't know this field will simply ignore it.
      context: liveContext,
    }),
  });
  if (!res.ok) throw new Error(`AI chat failed: ${res.status}`);
  onStatusChange?.("");
  return (await res.json()).response;
}

// Build a structured context object from alert/page context
// (sent to backend as `context` field — backend parses and injects into system prompt)
function buildLiveContext(
  alertCtx: AlertContext,
  snap: PageSnapshot,
): Record<string, unknown> {
  const ctx: Record<string, unknown> = {};
  if (snap.pageName) ctx.pageName = snap.pageName;
  if (snap.alerts?.length) ctx.alerts = snap.alerts.slice(0, 20);
  if (snap.incidents?.length) ctx.incidents = snap.incidents.slice(0, 10);
  if (snap.hitlQueue?.length) ctx.hitlQueue = snap.hitlQueue;
  if (snap.modelStats) ctx.modelStats = snap.modelStats;
  if (alertCtx.latestAlert) ctx.selectedAlert = alertCtx.latestAlert;
  if (alertCtx.latestAction) {
    ctx.queuedAction = alertCtx.latestAction;
    ctx.queuedRiskScore = alertCtx.latestRiskScore;
  }
  return ctx;
}

async function sendMessage(
  message: string,
  history: Message[],
  alertCtx: AlertContext,
  snap: PageSnapshot,
  onStatusChange?: (s: string) => void,
): Promise<string> {
  const systemPrompt = buildSystemPrompt(alertCtx, snap);
  if (IS_MOCK_AUTH) {
    return callAnthropicAPI(message, history, systemPrompt, onStatusChange);
  }
  const liveContext = buildLiveContext(alertCtx, snap);
  return callBackend(message, history, systemPrompt, liveContext, onStatusChange);
}

// ─── Markdown renderer ────────────────────────────────────────────────────────
function renderMd(text: string): string {
  // Handle fenced code blocks FIRST before other replacements
  text = text.replace(
    /```(\w+)?\n?([\s\S]*?)```/g,
    (_: string, _lang: string, code: string) => {
      const escaped = code
        .trim()
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
      return `<pre class="ac-codeblock"><code>${escaped}</code></pre>`;
    },
  );
  return text
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.*?)\*/g, "<em>$1</em>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/^#{1,3} (.*)/gm, "<h4>$1</h4>")
    .replace(/^(\d+)\. (.*)/gm, "<li data-ol>$2</li>")
    .replace(/^[-*] (.*)/gm, "<li>$1</li>")
    .replace(/(<li[^>]*>[\s\S]*?<\/li>)/g, "<ul>$1</ul>")
    .replace(
      /\[([^\]]+)\]\((https?:\/\/[^\)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener" style="color:var(--accent);text-decoration:underline;word-break:break-all;">$1</a>',
    )
    .replace(
      /(?<!href=")(https?:\/\/[^\s<>")\]]+)/g,
      '<a href="$1" target="_blank" rel="noopener" style="color:var(--accent);text-decoration:underline;word-break:break-all;">$1</a>',
    )
    .replace(/\n\n/g, "</p><p>")
    .replace(/\n/g, "<br/>");
}

// ─── Welcome message ──────────────────────────────────────────────────────────
const makeWelcome = (): Message => ({
  role: "assistant",
  content:
    "**AEGIS-AI operational.**\nAlert analysis ready.\n\nI have live access to your incidents, alerts and threat data. Ask me anything — technical analysis or just a quick question.",
  ts: nowTime(),
});

const SUGGESTIONS = [
  "Summarize current incidents",
  "What are the critical threats right now?",
  "Explain this alert",
  "Why did the RL agent choose this action?",
];

// ─── Component ────────────────────────────────────────────────────────────────
export function AegisChat() {
  const { onPrompt, alertContext, pageSnapshot } = useAegisChat();
  const [open, setOpen] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [sessions, setSessions] = useState<Session[]>(loadSessions);
  const [activeId, setActiveId] = useState<string | null>(loadActiveId);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [searchStatus, setSearchStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const activeSession = sessions.find((s) => s.id === activeId) ?? null;
  const currentMessages = activeSession?.messages ?? [makeWelcome()];

  useEffect(() => {
    saveSessions(sessions);
  }, [sessions]);
  useEffect(() => {
    saveActiveId(activeId);
  }, [activeId]);

  useEffect(() => {
    if (open)
      setTimeout(() => {
        bottomRef.current?.scrollIntoView({ behavior: "smooth" });
        if (!showHistory) inputRef.current?.focus();
      }, 180);
  }, [open, currentMessages, showHistory]);

  const sendRef = useRef<(text?: string) => void>(() => {});

  // Receive injected prompts from other components
  useEffect(() => {
    return onPrompt((prompt: string) => {
      setOpen(true);
      setShowHistory(false);
      setTimeout(() => sendRef.current(prompt), 300);
    });
  }, [onPrompt]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleInputChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    setInput(e.target.value);
    e.target.style.height = "auto";
    e.target.style.height = Math.min(e.target.scrollHeight, 140) + "px";
  };

  const newSession = useCallback(() => {
    const id = makeId();
    setSessions((prev) => [
      {
        id,
        title: "New session",
        messages: [makeWelcome()],
        createdAt: nowISO(),
        updatedAt: nowISO(),
      },
      ...prev,
    ]);
    setActiveId(id);
    setShowHistory(false);
    setError(null);
    setInput("");
    setTimeout(() => inputRef.current?.focus(), 200);
  }, []);

  const switchSession = (id: string) => {
    setActiveId(id);
    setShowHistory(false);
    setError(null);
    setInput("");
  };

  const deleteSession = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setSessions((prev) => prev.filter((s) => s.id !== id));
    if (activeId === id)
      setActiveId(sessions.filter((s) => s.id !== id)[0]?.id ?? null);
  };

  async function send(text?: string) {
    const msg = (text ?? input).trim();
    if (!msg || loading) return;
    setInput("");
    if (inputRef.current) inputRef.current.style.height = "auto";
    setError(null);

    const userMsg: Message = { role: "user", content: msg, ts: nowTime() };
    const iso = nowISO();
    let sid = activeId;
    let prevMsgs = currentMessages;

    if (!sid) {
      sid = makeId();
      prevMsgs = [makeWelcome()];
      setSessions((prev) => [
        {
          id: sid!,
          title: sessionTitle([userMsg]),
          messages: [...prevMsgs, userMsg],
          createdAt: iso,
          updatedAt: iso,
        },
        ...prev,
      ]);
      setActiveId(sid);
    } else {
      const newMsgs = [...prevMsgs, userMsg];
      setSessions((prev) =>
        prev.map((s) =>
          s.id === sid
            ? {
                ...s,
                messages: newMsgs,
                title: sessionTitle(newMsgs),
                updatedAt: iso,
              }
            : s,
        ),
      );
    }

    const histForCall = [...prevMsgs, userMsg];
    setLoading(true);
    setSearchStatus(null);
    try {
      const reply = await sendMessage(
        msg,
        histForCall,
        alertContext,
        pageSnapshot,
        (s) => setSearchStatus(s || null),
      );
      setSearchStatus(null);
      const aMsg: Message = {
        role: "assistant",
        content: reply,
        ts: nowTime(),
      };
      setSessions((prev) =>
        prev.map((s) =>
          s.id === sid
            ? { ...s, messages: [...s.messages, aMsg], updatedAt: nowISO() }
            : s,
        ),
      );
    } catch (e) {
      setSearchStatus(null);
      setError(e instanceof Error ? e.message : "Failed to reach AI");
    } finally {
      setLoading(false);
    }
  }

  // Keep sendRef pointing at latest send (fixes stale closure in onPrompt)
  useEffect(() => {
    sendRef.current = send;
  });

  const liveAlert = alertContext.latestAlert;
  const hasLiveData = !!(
    pageSnapshot.incidents?.length || pageSnapshot.alerts?.length
  );
  const showSugg = currentMessages.length <= 1 && !loading;

  return (
    <>
      <style>{CSS}</style>
      {open && <div className="ac-backdrop" onClick={() => setOpen(false)} />}

      <div className={`ac-sidebar ${open ? "ac-sidebar-open" : ""}`}>
        {/* ── Top bar ─────────────────────────────────────────────── */}
        <div className="ac-topbar">
          <div className="ac-brand">
            <span className="ac-hex">⬡</span>
            <div>
              <div className="ac-brandname">AEGIS-AI</div>
              <div className="ac-brandstatus">
                <span className="ac-dot" />
                {loading ? "processing…" : "operational"}
                {hasLiveData && <span className="ac-ctxpill">● live data</span>}
              </div>
            </div>
          </div>
          <div className="ac-topactions">
            <button
              className="ac-iconbtn"
              title="New chat"
              onClick={newSession}
            >
              ✦
            </button>
            <button
              className={`ac-iconbtn ${showHistory ? "ac-iconbtn-active" : ""}`}
              title="History"
              onClick={() => setShowHistory((p) => !p)}
            >
              ☰
            </button>
            <button
              className="ac-iconbtn ac-closebtn"
              onClick={() => setOpen(false)}
            >
              ✕
            </button>
          </div>
        </div>

        {/* ── Alert context banner ─────────────────────────────────── */}
        {liveAlert && (
          <div className="ac-ctxbanner">
            <span className="ac-ctxdot" />
            <span className="ac-ctxlabel">ALERT LOADED</span>
            <span className="ac-ctxtext">
              {liveAlert.type.toUpperCase()} · {liveAlert.src_ip} →{" "}
              {liveAlert.dst_ip} ·{" "}
              {Math.round((liveAlert.confidence ?? 0) * 100)}%
            </span>
          </div>
        )}

        {/* ── Page context bar ────────────────────────────────────── */}
        {pageSnapshot.pageName && !liveAlert && (
          <div className="ac-pagebanner">
            <span className="ac-pageicon">◈</span>
            <span className="ac-pagetext">
              Reading live data from <strong>{pageSnapshot.pageName}</strong>
              {pageSnapshot.incidents &&
                ` — ${pageSnapshot.incidents.length} incidents`}
              {pageSnapshot.alerts && ` — ${pageSnapshot.alerts.length} alerts`}
            </span>
          </div>
        )}

        {/* ── History panel ────────────────────────────────────────── */}
        <div
          className={`ac-histpanel ${showHistory ? "ac-histpanel-open" : ""}`}
        >
          <div className="ac-histlabel">SESSIONS</div>
          {sessions.length === 0 && (
            <div className="ac-histempty">No sessions yet</div>
          )}
          {sessions.map((s) => (
            <div
              key={s.id}
              className={`ac-histitem ${s.id === activeId ? "ac-histitem-active" : ""}`}
              onClick={() => switchSession(s.id)}
            >
              <div className="ac-histicon">⬡</div>
              <div className="ac-histinfo">
                <div className="ac-histtitle">{s.title}</div>
                <div className="ac-histmeta">
                  {s.messages.length - 1} msgs · {relTime(s.updatedAt)}
                </div>
              </div>
              <button
                className="ac-histdel"
                onClick={(e) => deleteSession(s.id, e)}
              >
                ×
              </button>
            </div>
          ))}
        </div>

        {/* ── Messages ─────────────────────────────────────────────── */}
        <div
          className="ac-msgs"
          onClick={() => showHistory && setShowHistory(false)}
        >
          {currentMessages.map((m, i) => (
            <div key={i} className={`ac-row ac-${m.role}`}>
              {m.role === "assistant" && <span className="ac-msgicon">⬡</span>}
              <div className="ac-wrap">
                <div
                  className="ac-bbl"
                  dangerouslySetInnerHTML={{
                    __html: `<p>${renderMd(m.content)}</p>`,
                  }}
                />
                <div className="ac-ts">{m.ts}</div>
              </div>
            </div>
          ))}
          {loading && (
            <div className="ac-row ac-assistant">
              <span className="ac-msgicon">⬡</span>
              <div className="ac-wrap">
                {searchStatus ? (
                  <div className="ac-bbl ac-searching">
                    <span className="ac-search-icon">⌕</span>
                    <span className="ac-search-text">{searchStatus}</span>
                  </div>
                ) : (
                  <div className="ac-bbl ac-typing">
                    <span />
                    <span />
                    <span />
                  </div>
                )}
              </div>
            </div>
          )}
          {error && <div className="ac-err">⚠ {error}</div>}
          <div ref={bottomRef} />
        </div>

        {/* ── Suggestions ──────────────────────────────────────────── */}
        {showSugg && !showHistory && (
          <div className="ac-sugg">
            {SUGGESTIONS.map((s) => (
              <button key={s} className="ac-chip" onClick={() => send(s)}>
                {s}
              </button>
            ))}
          </div>
        )}

        {/* ── Footer ───────────────────────────────────────────────── */}
        <div className="ac-foot">
          <div className="ac-inputwrap">
            <textarea
              ref={inputRef}
              className="ac-in"
              placeholder="Ask anything — threats, incidents, or just chat…"
              value={input}
              onChange={handleInputChange}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  send();
                }
              }}
              disabled={loading}
              rows={1}
            />
            <button
              className="ac-go"
              onClick={() => send()}
              disabled={loading || !input.trim()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="currentColor"
              >
                <path d="M2.01 21L23 12 2.01 3 2 10l15 2-15 2z" />
              </svg>
            </button>
          </div>
          <div className="ac-hint">Enter to send · Shift+Enter for newline</div>
        </div>
      </div>

      {/* ── FAB ──────────────────────────────────────────────────────── */}
      <button
        className={`ac-fab ${open ? "ac-fab-on" : ""} ${liveAlert && !open ? "ac-fab-alert" : ""}`}
        onClick={() => setOpen((p) => !p)}
        title="AEGIS-AI"
      >
        <span className="ac-fabicon">⬡</span>
        {!open && liveAlert && <span className="ac-fabpulse" />}
        {!open && sessions.length > 0 && (
          <span className="ac-fabcount">{sessions.length}</span>
        )}
      </button>
    </>
  );
}

// ─── Styles ───────────────────────────────────────────────────────────────────
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&display=swap');

/* FAB */
.ac-fab {
  position:fixed; bottom:28px; right:28px; z-index:1001;
  width:56px; height:56px; background:var(--accent); border:none; cursor:pointer;
  display:flex; align-items:center; justify-content:center;
  clip-path:polygon(50% 0%,100% 25%,100% 75%,50% 100%,0% 75%,0% 25%);
  transition:transform 0.2s,box-shadow 0.2s,background 0.2s,opacity 0.2s,pointer-events 0s;
  box-shadow:0 0 28px rgba(0,212,232,0.5);
}
.ac-fab:hover { transform:scale(1.08); box-shadow:0 0 44px rgba(0,212,232,0.7); }
.ac-fab-on { opacity:0; pointer-events:none; }
.ac-fab-alert { box-shadow:0 0 32px rgba(224,60,82,0.5); background:var(--danger); }
.ac-fabicon { font-size:26px; color:var(--bg-base); line-height:1; }
.ac-fab-on .ac-fabicon { color:var(--accent); }
.ac-fabpulse {
  position:absolute; inset:-5px;
  clip-path:polygon(50% 0%,100% 25%,100% 75%,50% 100%,0% 75%,0% 25%);
  border:2px solid var(--danger); animation:fabpulse 1.5s ease-in-out infinite;
}
@keyframes fabpulse { 0%,100%{opacity:0.9;transform:scale(1)} 50%{opacity:0;transform:scale(1.35)} }
.ac-fabcount {
  position:absolute; top:-5px; right:-5px;
  background:var(--danger); color:#fff; font-family:var(--font-mono);
  font-size:11px; font-weight:700; width:17px; height:17px;
  border-radius:50%; display:flex; align-items:center; justify-content:center;
  border:2px solid var(--bg-base);
}

/* Backdrop */
.ac-backdrop { position:fixed; inset:0; z-index:998; background:rgba(8,12,20,0.65); backdrop-filter:blur(4px); }

/* Sidebar */
.ac-sidebar {
  position:fixed; top:0; right:0; bottom:0; z-index:999;
  width:520px; background:var(--bg-base);
  border-left:1px solid rgba(0,212,232,0.12);
  display:flex; flex-direction:column;
  transform:translateX(100%);
  transition:transform 0.3s cubic-bezier(0.4,0,0.2,1);
  box-shadow:-12px 0 60px rgba(0,0,0,0.8);
}
.ac-sidebar-open { transform:translateX(0); }

/* Top bar */
.ac-topbar {
  display:flex; align-items:center; justify-content:space-between;
  padding:18px 22px;
  border-bottom:1px solid rgba(0,212,232,0.08);
  background:rgba(0,212,232,0.02); flex-shrink:0;
}
.ac-brand { display:flex; align-items:center; gap:13px; }
.ac-hex { font-size:28px; color:var(--accent); text-shadow:0 0 18px rgba(0,212,232,0.8); }
.ac-brandname { font-family:var(--font-mono); font-size:15px; font-weight:700; letter-spacing:0.12em; color:var(--text-bright); }
.ac-brandstatus { font-family:var(--font-mono); font-size:11px; color:var(--text-muted); display:flex; align-items:center; gap:6px; margin-top:3px; }
.ac-dot { width:6px; height:6px; background:var(--safe); border-radius:50%; animation:acp 2s ease-in-out infinite; flex-shrink:0; }
.ac-ctxpill { color:var(--safe); font-size:11px; letter-spacing:0.06em; }
.ac-topactions { display:flex; align-items:center; gap:4px; }
.ac-iconbtn { font-size:15px; color:var(--text-muted); background:none; border:none; cursor:pointer; padding:7px 9px; font-family:var(--font-mono); transition:color 0.15s,background 0.15s; border-radius:2px; }
.ac-iconbtn:hover { color:var(--text-bright); background:rgba(255,255,255,0.04); }
.ac-iconbtn-active { color:var(--accent) !important; }
.ac-closebtn:hover { color:var(--danger); }

/* Alert context banner */
.ac-ctxbanner {
  display:flex; align-items:center; gap:8px; padding:8px 22px;
  background:rgba(224,60,82,0.07); border-bottom:1px solid rgba(224,60,82,0.18);
  flex-shrink:0;
}
.ac-ctxdot { width:5px; height:5px; border-radius:50%; background:var(--danger); flex-shrink:0; animation:acp 1.2s ease-in-out infinite; }
.ac-ctxlabel { font-family:var(--font-mono); font-size:11px; letter-spacing:0.18em; color:var(--danger); flex-shrink:0; }
.ac-ctxtext { font-family:var(--font-mono); font-size:12px; color:var(--danger-bright); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }

/* Page context bar */
.ac-pagebanner {
  display:flex; align-items:center; gap:8px; padding:7px 22px;
  background:rgba(0,212,232,0.04); border-bottom:1px solid rgba(0,212,232,0.08);
  flex-shrink:0;
}
.ac-pageicon { font-size:11px; color:var(--accent); flex-shrink:0; }
.ac-pagetext { font-family:var(--font-mono); font-size:12px; color:var(--text-muted); }
.ac-pagetext strong { color:var(--accent); }

/* History */
.ac-histpanel { flex-shrink:0; max-height:0; overflow:hidden; transition:max-height 0.28s ease; background:rgba(0,0,0,0.25); }
.ac-histpanel-open { max-height:300px; overflow-y:auto; border-bottom:1px solid rgba(0,212,232,0.08); scrollbar-width:thin; scrollbar-color:rgba(0,212,232,0.1) transparent; }
.ac-histlabel { font-family:var(--font-mono); font-size:11px; letter-spacing:0.18em; color:var(--text-soft); padding:13px 22px 7px; }
.ac-histempty { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); padding:10px 22px 14px; }
.ac-histitem { display:flex; align-items:center; gap:11px; padding:11px 22px; cursor:pointer; border-left:2px solid transparent; transition:background 0.15s,border-color 0.15s; }
.ac-histitem:hover { background:rgba(0,212,232,0.04); border-left-color:rgba(0,212,232,0.2); }
.ac-histitem-active { background:rgba(0,212,232,0.07); border-left-color:var(--accent); }
.ac-histicon { font-size:12px; color:var(--text-soft); flex-shrink:0; }
.ac-histitem-active .ac-histicon { color:var(--accent); }
.ac-histinfo { flex:1; min-width:0; }
.ac-histtitle { font-family:var(--font-mono); font-size:13px; color:var(--text-muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.ac-histitem-active .ac-histtitle { color:var(--text-head); }
.ac-histmeta { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); margin-top:3px; }
.ac-histdel { font-size:17px; color:var(--text-soft); background:none; border:none; cursor:pointer; padding:2px 5px; flex-shrink:0; transition:color 0.15s; }
.ac-histdel:hover { color:var(--danger); }

/* Messages */
.ac-msgs {
  flex:1; overflow-y:auto; padding:24px 22px;
  display:flex; flex-direction:column; gap:24px;
  scrollbar-width:thin; scrollbar-color:rgba(0,212,232,0.08) transparent;
}
.ac-row { display:flex; gap:12px; align-items:flex-start; }
.ac-user { flex-direction:row-reverse; }
.ac-msgicon { font-size:16px; color:var(--accent); margin-top:6px; flex-shrink:0; opacity:0.6; }
.ac-wrap { max-width:92%; display:flex; flex-direction:column; gap:5px; }
.ac-user .ac-wrap { align-items:flex-end; }

.ac-bbl {
  font-family:var(--font-mono); font-size:14px; line-height:1.85;
  color:var(--text-body); padding:14px 18px;
  background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.05);
  word-break:break-word; overflow-wrap:anywhere;
}
.ac-user .ac-bbl { background:var(--accent-dim); border-color:var(--accent-border); color:var(--text-body); }
.ac-bbl p { margin:0 0 10px; }
.ac-bbl p:last-child { margin:0; }
.ac-bbl h4 { font-size:14px; color:var(--accent); margin:8px 0 4px; font-weight:700; }
.ac-bbl strong { color:var(--accent); font-weight:700; }
.ac-bbl em { color:var(--info); font-style:normal; }
.ac-bbl code { font-family:var(--font-mono); font-size:12.5px; background:rgba(0,212,232,0.1); color:var(--accent); padding:2px 7px; border-radius:2px; }
.ac-bbl ul { margin:8px 0; padding-left:20px; }
.ac-bbl li { margin:4px 0; color:var(--text-body); }
.ac-bbl pre.ac-codeblock {
  background:var(--bg-raised); border:1px solid rgba(0,212,232,0.15);
  border-radius:2px; padding:14px 16px; margin:10px 0;
  overflow-x:auto; white-space:pre; font-size:12px; line-height:1.6;
}
.ac-bbl pre.ac-codeblock code {
  font-family:var(--font-mono); color:var(--accent);
  background:none; padding:0; font-size:12px;
}
.ac-ts { font-family:var(--font-mono); font-size:11px; color:var(--text-soft); letter-spacing:0.05em; }

/* Typing / searching indicators */
.ac-typing { display:flex; align-items:center; gap:7px; padding:16px 18px !important; }
.ac-typing span { width:7px; height:7px; background:var(--text-soft); border-radius:50%; animation:acb 1.3s ease-in-out infinite; }
.ac-typing span:nth-child(2) { animation-delay:0.15s; }
.ac-typing span:nth-child(3) { animation-delay:0.3s; }

.ac-searching {
  display:flex; align-items:center; gap:10px;
  padding:12px 16px !important;
  border-color:rgba(0,212,232,0.2) !important;
  background:rgba(0,212,232,0.05) !important;
  animation:searchpulse 1.8s ease-in-out infinite;
}
.ac-search-icon { font-size:16px; color:var(--accent); flex-shrink:0; animation:acb 1.3s ease-in-out infinite; }
.ac-search-text { font-family:var(--font-mono); font-size:12px; color:var(--accent); opacity:0.8; }
@keyframes searchpulse { 0%,100%{border-color:rgba(0,212,232,0.2)} 50%{border-color:rgba(0,212,232,0.5)} }

.ac-err { font-family:var(--font-mono); font-size:11px; color:var(--danger); padding:10px 14px; border:1px solid rgba(224,60,82,0.2); background:rgba(224,60,82,0.05); margin:0 4px; }

/* Suggestions */
.ac-sugg { padding:0 22px 14px; display:flex; flex-wrap:wrap; gap:8px; flex-shrink:0; }
.ac-chip {
  font-family:var(--font-mono); font-size:12px; color:var(--text-muted);
  background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06);
  padding:7px 13px; cursor:pointer; text-align:left;
  transition:color 0.15s,border-color 0.15s,background 0.15s;
}
.ac-chip:hover { color:var(--accent); border-color:rgba(0,212,232,0.3); background:rgba(0,212,232,0.05); }

/* Footer */
.ac-foot { flex-shrink:0; padding:14px 22px 18px; border-top:1px solid rgba(0,212,232,0.07); }
.ac-inputwrap { display:flex; gap:0; align-items:flex-end; }
.ac-in {
  flex:1; background:rgba(0,212,232,0.04); border:1px solid rgba(0,212,232,0.18);
  border-right:none; padding:12px 15px;
  font-family:var(--font-mono); font-size:14px; color:var(--text-head);
  outline:none; caret-color:var(--accent); resize:none; line-height:1.6;
  transition:border-color 0.15s; min-height:46px; max-height:140px; overflow-y:auto;
}
.ac-in:focus { border-color:rgba(0,212,232,0.4); }
.ac-in::placeholder { color:var(--text-muted); }
.ac-in:disabled { opacity:0.35; }
.ac-go {
  background:var(--accent); border:1px solid var(--accent); color:var(--bg-base);
  padding:12px 18px; cursor:pointer; flex-shrink:0;
  transition:opacity 0.15s; display:flex; align-items:center; justify-content:center;
  min-height:46px;
}
.ac-go:hover:not(:disabled) { opacity:0.85; }
.ac-go:disabled { opacity:0.25; cursor:not-allowed; }
.ac-hint { font-family:var(--font-mono); font-size:12px; color:var(--text-muted); margin-top:8px; letter-spacing:0.05em; }

@keyframes acp { 0%,100%{opacity:1} 50%{opacity:0.3} }
@keyframes acb { 0%,80%,100%{transform:translateY(0)} 40%{transform:translateY(-6px)} }

@media(max-width:600px) { .ac-sidebar{width:100vw;} .ac-fab{right:16px;bottom:16px;} }
`;
