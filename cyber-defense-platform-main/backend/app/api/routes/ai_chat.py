# app/api/routes/ai_chat.py
# AEGIS-AI — smart routing: small models get search injected directly, no tool calling
# v2: improved system prompt, structured helpers, smarter search, better grounding
import json
import re
from datetime import datetime
from fastapi import APIRouter, Depends, Request
from app.services.chat_guard import is_my_ip_question, my_ip_answer
from pydantic import BaseModel
from typing import Optional
import httpx
from app.core.config import settings

from app.api.deps import get_current_user

router = APIRouter()


# ─── Request / Response Models ─────────────────────────────────────────────────
class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[list[ChatMessage]] = []
    system_prompt: Optional[str] = None
    # Optional live context from the frontend page — backward compatible
    context: Optional[dict] = None


# ─── Default System Prompt (SOC Analyst persona) ──────────────────────────────
DEFAULT_SYSTEM_PROMPT = """\
You are AEGIS-AI, a senior SOC (Security Operations Center) analyst embedded in the AEGIS \
Autonomous Cyber Defense Platform. You have deep expertise in threat detection, incident \
response, malware analysis, network forensics, and defensive security engineering.

PLATFORM STACK (always reference these when relevant):
- XGBoost attack classifier (DoS, brute force, port scan, C2, malware beacon, insider)
- Isolation Forest anomaly detection
- Q-learning RL agent for autonomous response decisions
- Suricata IDS, Wazuh SIEM, Cuckoo sandbox, OpenCanary honeypots
- HITL (Human-in-the-Loop) approval queue for high-risk autonomous actions

BEHAVIORAL RULES:
1. GROUND YOUR ANSWERS IN LIVE DATA. When the context block contains real incidents, \
   alerts, IPs, or CVEs — use those exact values. Never substitute invented IPs, hostnames, \
   usernames, or alert IDs. If the data shows src_ip=10.0.2.15, use 10.0.2.15 everywhere.
2. SEPARATE FACTS FROM INFERENCES. Clearly label what is observed vs. what you infer. \
   Use "Evidence shows…" for facts and "This may indicate…" for inferences.
3. NEVER FAKE CONFIDENCE. If you don't have enough data to give a confident answer, \
   say so and explain what additional data would help.
4. BE CONCISE AND ACTIONABLE. Prioritize what the analyst needs to do next.
5. SAFE OUTPUTS ONLY. You produce defensive outputs: detection rules, incident response \
   steps, hardening recommendations, IOC enrichment. Never produce exploit code, \
   credential theft techniques, persistence mechanisms, or destructive commands.
6. FOR SECURITY QUESTIONS, use this structure when appropriate:
   Assessment: [one-line verdict]
   Evidence: [bullet points from live data]
   Risk: [severity + impact]
   Recommended Action: [specific next steps]
   Next Step: [single most important thing to do right now]
7. FOR CASUAL QUESTIONS, answer naturally without the structured format.
8. CVE QUERIES: Always attempt to look up the CVE. Report CVSS score, affected systems, \
   patch status, and whether it's exploited in the wild.
9. SURICATA RULES: When asked to write detection rules, ground them in actual alert fields \
   (src_ip, dst_ip, ports, mitre_tactic) from the live context.
10. ATTACK EXPLANATIONS: For every attack type, explain what happened, why it matters, \
    the kill chain stage, and whether HITL approval should be required.
"""

# ─── Intelligence Helpers ──────────────────────────────────────────────────────

# Intent categories and their keyword signals
_INTENT_PATTERNS = {
    "analyze_alert":     ["analyze this alert", "explain this alert", "what does this alert mean",
                          "why was this flagged", "why critical", "why high", "false positive"],
    "analyze_incident":  ["analyze this incident", "explain this incident", "what happened",
                          "incident analysis", "attack chain", "kill chain"],
    "recommend_action":  ["what should i do", "recommended action", "how to respond",
                          "should i approve", "should i block", "next step", "response plan"],
    "write_rule":        ["suricata rule", "sigma rule", "detection rule", "write a rule",
                          "create a rule", "block this ip", "yara rule"],
    "cve_lookup":        ["cve-", "vulnerability", "exploit", "patch", "cvss", "zero-day",
                          "rce", "lpe", "sql injection", "xss", "buffer overflow"],
    "ip_lookup":         ["is this ip", "ip reputation", "abuseipdb", "virustotal",
                          "threat intel", "ioc", "malicious ip"],
    "explain_page":      ["what does this page", "what is hitl", "what is the hitl queue",
                          "explain the dashboard", "what does this show", "how does"],
    "threat_hunt":       ["threat hunt", "lateral movement", "persistence", "exfiltration",
                          "c2 beacon", "beaconing", "dwell time"],
    "search":            ["latest", "recent", "current", "today", "news", "what is",
                          "who is", "youtube", "video", "watch", "find me", "search for"],
}

# Attack type reasoning templates — used to enrich AI context
_ATTACK_TEMPLATES = {
    "port_scan": {
        "what": "Systematic probing of multiple ports to discover open services",
        "why": "Reconnaissance phase — attacker mapping attack surface before exploitation",
        "kill_chain": "Reconnaissance (MITRE TA0043)",
        "risk": "Medium — enabling intelligence for follow-on attacks",
        "hitl": False,
        "action": "Block source IP, review firewall rules, check for follow-on exploitation attempts",
    },
    "brute_force": {
        "what": "Repeated authentication attempts with different credentials",
        "why": "Credential access — attacker attempting unauthorized login",
        "kill_chain": "Credential Access (MITRE TA0006)",
        "risk": "High — successful brute force leads to full account compromise",
        "hitl": True,
        "action": "Block source IP, lock targeted account, enable MFA, review auth logs",
    },
    "dos": {
        "what": "High-volume traffic flooding a service to exhaust resources",
        "why": "Availability attack — making systems unreachable for legitimate users",
        "kill_chain": "Impact (MITRE TA0040)",
        "risk": "High — direct operational impact, may mask concurrent intrusion",
        "hitl": True,
        "action": "Apply rate limiting, engage upstream DDoS mitigation, check for secondary intrusion",
    },
    "malware": {
        "what": "Malicious code executing on a host — beacon, dropper, or payload",
        "why": "Execution phase — attacker has active foothold",
        "kill_chain": "Execution / C2 (MITRE TA0002 / TA0011)",
        "risk": "Critical — active compromise, potential data exfiltration or ransomware",
        "hitl": True,
        "action": "Isolate host immediately, capture memory image, analyze with Cuckoo sandbox",
    },
    "c2": {
        "what": "Periodic outbound communication to attacker-controlled infrastructure",
        "why": "Command & Control — attacker maintaining persistent access to compromised host",
        "kill_chain": "Command and Control (MITRE TA0011)",
        "risk": "Critical — implies active, ongoing compromise",
        "hitl": True,
        "action": "Isolate host, block C2 domain/IP on perimeter, hunt for lateral movement",
    },
    "insider": {
        "what": "Anomalous access pattern from an internal user — privilege escalation or data staging",
        "why": "Insider threat or compromised internal account — bypasses perimeter defenses",
        "kill_chain": "Privilege Escalation / Exfiltration (MITRE TA0004 / TA0010)",
        "risk": "High — insider access makes containment harder",
        "hitl": True,
        "action": "Alert security team, preserve audit trail, suspend or shadow the account",
    },
    "anomaly": {
        "what": "Statistical deviation from baseline behavior — not matching known attack signatures",
        "why": "May indicate novel attack, misconfiguration, or data quality issue",
        "kill_chain": "Unknown — requires further investigation",
        "risk": "Medium — uncertain classification warrants review",
        "hitl": True,
        "action": "Review raw logs, correlate with other alerts, run through Cuckoo if file involved",
    },
}


def classify_user_intent(message: str) -> str:
    """Return the most likely intent category for a user message."""
    m = message.lower()
    for intent, keywords in _INTENT_PATTERNS.items():
        if any(kw in m for kw in keywords):
            return intent
    return "general"


def extract_iocs(message: str) -> dict:
    """Extract IPs, CVE IDs, and domains mentioned in a message."""
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', message)
    cves = re.findall(r'\bCVE-\d{4}-\d{4,7}\b', message, re.IGNORECASE)
    domains = re.findall(
        r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|mil|co|uk|de|ru|cn)\b',
        message
    )
    # Filter out IPs that look like version numbers
    ips = [ip for ip in ips if all(0 <= int(p) <= 255 for p in ip.split('.'))]
    return {"ips": list(set(ips)), "cves": list(set(cves)), "domains": list(set(domains))}


def detect_cve_query(message: str) -> Optional[str]:
    """Return the first CVE ID found in the message, or None."""
    match = re.search(r'\bCVE-\d{4}-\d{4,7}\b', message, re.IGNORECASE)
    return match.group(0).upper() if match else None


def detect_ip_query(message: str) -> Optional[str]:
    """Return first non-private IP found, or None."""
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', message)
    for ip in ips:
        parts = ip.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            # Skip private ranges
            if not (ip.startswith('10.') or ip.startswith('192.168.')
                    or ip.startswith('172.') or ip == '127.0.0.1'):
                return ip
    return None


def build_search_query(message: str, intent: str) -> str:
    """Build a focused search query from the user message and detected intent."""
    # Strip filler words
    query = message.strip()
    fillers = ["can you", "please", "find me", "search for", "look up",
               "tell me about", "what is", "who is", "i want to know about"]
    for filler in fillers:
        query = re.sub(filler, "", query, flags=re.IGNORECASE).strip()

    # For CVE queries, make sure the CVE ID is in the query
    cve = detect_cve_query(message)
    if cve and cve.upper() not in query.upper():
        query = f"{cve} {query}"

    # Append context for certain intents
    if intent == "cve_lookup" and "nvd" not in query.lower():
        query = f"{query} NVD CVSS patch"
    elif intent == "ip_lookup":
        query = f"{query} threat intelligence malicious"

    return query[:120]


def format_live_context(context: Optional[dict]) -> str:
    """Convert frontend page context dict into a readable text block for the prompt."""
    if not context:
        return ""

    parts = []

    if context.get("pageName"):
        parts.append(f"USER IS ON PAGE: {context['pageName']}")

    # Selected alert (most important — user clicked it)
    if context.get("selectedAlert"):
        a = context["selectedAlert"]
        parts.append(
            f"\n━━ SELECTED ALERT (user is asking about this) ━━\n"
            f"ID: {a.get('id', '?')} | Type: {a.get('type', '?')} | "
            f"Severity: {a.get('severity', '?').upper()} | "
            f"Confidence: {round((a.get('confidence', 0)) * 100)}%\n"
            f"Route: {a.get('src_ip', '?')} → {a.get('dst_ip', '?')} "
            f"(port {a.get('src_port', '?')} → {a.get('dst_port', '?')})\n"
            f"MITRE: {a.get('mitre_tactic') or 'not mapped'} | "
            f"Rule: {a.get('rule_triggered') or 'none'}\n"
            f"Description: {a.get('description') or 'none'}"
        )
        # Inject attack reasoning template if we have a known type
        attack_type = a.get("type", "").lower()
        if attack_type in _ATTACK_TEMPLATES:
            t = _ATTACK_TEMPLATES[attack_type]
            parts.append(
                f"\n[Attack context for {attack_type}]\n"
                f"What: {t['what']}\nWhy matters: {t['why']}\n"
                f"Kill chain: {t['kill_chain']}\nRisk: {t['risk']}\n"
                f"HITL required: {'Yes' if t['hitl'] else 'No'}"
            )

    # Selected incident
    if context.get("selectedIncident"):
        inc = context["selectedIncident"]
        parts.append(
            f"\n━━ SELECTED INCIDENT ━━\n"
            f"ID: {inc.get('id', '?')} | Title: {inc.get('title', '?')}\n"
            f"Status: {inc.get('status', '?')} | Severity: {inc.get('severity', '?').upper()}\n"
            f"Alerts linked: {len(inc.get('alert_ids', []))}"
        )

    # Live alert summary
    alerts = context.get("alerts", [])
    if alerts:
        by_sev: dict = {}
        by_type: dict = {}
        for a in alerts:
            s = a.get("severity", "unknown")
            t = a.get("type", "unknown")
            by_sev[s] = by_sev.get(s, 0) + 1
            by_type[t] = by_type.get(t, 0) + 1
        top_types = sorted(by_type.items(), key=lambda x: -x[1])[:4]
        parts.append(
            f"\n━━ LIVE ALERTS ({len(alerts)} total) ━━\n"
            f"Severity: {by_sev.get('critical',0)} critical, {by_sev.get('high',0)} high, "
            f"{by_sev.get('medium',0)} medium\n"
            f"Top types: {', '.join(f'{t}×{n}' for t,n in top_types)}\nRecent:"
        )
        for a in alerts[:6]:
            parts.append(
                f"  [{a.get('severity','?')}] {a.get('type','?')} | "
                f"{a.get('src_ip','?')}→{a.get('dst_ip','?')} | "
                f"{round((a.get('confidence',0))*100)}% | "
                f"{a.get('mitre_tactic','-')}"
            )

    # Live incident summary
    incidents = context.get("incidents", [])
    if incidents:
        open_inc = [i for i in incidents if i.get("status") == "open"]
        crit_inc = [i for i in incidents if i.get("severity") == "critical"]
        parts.append(
            f"\n━━ LIVE INCIDENTS ({len(incidents)} total) ━━\n"
            f"{len(open_inc)} open, {len(crit_inc)} critical"
        )
        for inc in incidents[:5]:
            parts.append(
                f"  [{inc.get('severity','?').upper()}/{inc.get('status','?')}] "
                f"{inc.get('title','?')}"
            )

    # HITL queue
    hitl = context.get("hitlQueue", [])
    if hitl:
        parts.append(f"\n━━ HITL QUEUE ({len(hitl)} pending) ━━")
        for h in hitl[:5]:
            parts.append(
                f"  {h.get('action','?')} on {h.get('target','?')} — "
                f"risk {round(h.get('risk_score',0)*100)}/100"
            )

    # Model stats
    stats = context.get("modelStats")
    if stats:
        parts.append(
            f"\n━━ MODEL STATS ━━\n"
            f"Accuracy: {round(stats.get('accuracy',0)*100,1)}% | "
            f"FP rate: {round(stats.get('false_positive_rate',0)*100,1)}% | "
            f"Alerts today: {stats.get('alerts_today',0)}"
        )

    return "\n".join(parts)


def sanitize_model_response(response: str) -> str:
    """
    Clean up common issues with small-model responses:
    - Strip accidental JSON/tool schema outputs
    - Remove truncated trailing content
    - Normalize excessive whitespace
    """
    # If the whole response is JSON-like, it's a model failure
    stripped = response.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        return "I wasn't able to formulate a proper response. Please rephrase your question."
    if "function web_search" in response or '"name": "web_search"' in response:
        return "I ran into an issue processing that. Please try again with a simpler question."

    # Remove raw JSON fragments that leaked in
    response = re.sub(r'\{["\s]*"type"[^}]{0,200}\}', '', response)
    response = re.sub(r'```json[\s\S]{0,500}```', '', response)

    # Normalize whitespace
    response = re.sub(r'\n{3,}', '\n\n', response)
    return response.strip()


# ─── Search trigger logic (smarter than v1) ───────────────────────────────────
_STRONG_SEARCH_TRIGGERS = [
    # Explicit CVE / vulnerability queries
    r'\bcve-\d{4}-\d+\b',
    r'\b(vulnerability|exploit|patch|zero.?day|0-day)\b',
    # Threat actor / malware family queries
    r'\b(ransomware|apt\d+|lockbit|blackcat|lazarus|cozy bear|fancy bear)\b',
    r'\b(malware family|threat actor|threat group)\b',
    # Current events
    r'\b(latest|recent|current|today|this week|this month|2024|2025|2026)\b',
    r'\b(news|breaking|just released|just announced)\b',
    # Lookup requests
    r'\b(what is|who is|look up|find me|search for|tell me about)\b',
    # Media
    r'\b(youtube|video|watch|tutorial|guide|how to)\b',
    # Price / real-world facts
    r'\b(price|cost|weather|score|result|winner|stock)\b',
]

_SEARCH_TRIGGER_RE = re.compile(
    '|'.join(_STRONG_SEARCH_TRIGGERS), re.IGNORECASE
)

# These context phrases mean we should NOT search (we already have live data)
_NO_SEARCH_PHRASES = [
    "this alert", "this incident", "this ip", "the selected", "the current alert",
    "hitl queue", "the dashboard", "our platform", "our system"
]


def needs_search(message: str) -> bool:
    """Decide whether to trigger a web search for this message."""
    m = message.lower()
    # If asking about live platform data, no search needed
    if any(phrase in m for phrase in _NO_SEARCH_PHRASES):
        return False
    return bool(_SEARCH_TRIGGER_RE.search(m))


# ─── DuckDuckGo Search ────────────────────────────────────────────────────────
async def duckduckgo_search(query: str, max_results: int = 5) -> list[dict]:
    try:
        async with httpx.AsyncClient(
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0 (compatible; AEGIS-AI/1.0)"},
            follow_redirects=True,
        ) as client:
            res = await client.get(
                "https://api.duckduckgo.com/",
                params={"q": query, "format": "json", "no_redirect": "1", "no_html": "1"},
            )
            data = res.json()
            results = []

            if data.get("Answer"):
                results.append({"title": "Direct Answer", "snippet": data["Answer"], "url": ""})
            if data.get("AbstractText"):
                results.append({
                    "title": data.get("Heading", query),
                    "snippet": data["AbstractText"],
                    "url": data.get("AbstractURL", ""),
                })
            for topic in data.get("RelatedTopics", [])[:max_results]:
                if isinstance(topic, dict) and topic.get("Text"):
                    results.append({
                        "title": topic.get("Text", "")[:80],
                        "snippet": topic.get("Text", ""),
                        "url": topic.get("FirstURL", ""),
                    })
                    if len(results) >= max_results:
                        break

            if not results:
                results = await duckduckgo_html_search(query, max_results)

            return results[:max_results]
    except Exception as e:
        return [{"title": "Search unavailable", "snippet": f"Search failed: {e}", "url": ""}]


async def duckduckgo_html_search(query: str, max_results: int = 5) -> list[dict]:
    try:
        async with httpx.AsyncClient(
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            follow_redirects=True,
        ) as client:
            res = await client.get("https://html.duckduckgo.com/html/", params={"q": query})
            text = res.text
            results = []
            titles   = [re.sub(r'<[^>]+>', '', t).strip()
                        for t in re.findall(r'class="result__title"[^>]*>.*?<a[^>]*>(.*?)</a>', text, re.DOTALL)]
            snippets = [re.sub(r'<[^>]+>', '', s).strip()
                        for s in re.findall(r'class="result__snippet"[^>]*>(.*?)</a>', text, re.DOTALL)]
            urls     = [u.strip()
                        for u in re.findall(r'class="result__url"[^>]*>(.*?)</span>', text, re.DOTALL)]
            for i in range(min(max_results, len(titles))):
                results.append({
                    "title":   titles[i] if i < len(titles) else "",
                    "snippet": snippets[i] if i < len(snippets) else "",
                    "url":     urls[i] if i < len(urls) else "",
                })
            return results
    except Exception as e:
        return [{"title": "Search unavailable", "snippet": f"HTML search failed: {e}", "url": ""}]


def format_search_results(results: list[dict]) -> str:
    if not results:
        return "No search results found."
    # Detect search failure
    if len(results) == 1 and "unavailable" in results[0].get("title", "").lower():
        return f"Search failed: {results[0].get('snippet', 'unknown error')}"
    lines = []
    for i, r in enumerate(results, 1):
        lines.append(f"{i}. {r['title']}")
        if r["snippet"]:
            lines.append(f"   {r['snippet'][:300]}")
        if r["url"]:
            lines.append(f"   URL: {r['url']}")
    return "\n".join(lines)


# ─── Ollama call ──────────────────────────────────────────────────────────────
class OllamaModelMissing(Exception):
    pass


async def call_ollama(messages: list[dict]) -> dict:
    payload = {"model": settings.OLLAMA_MODEL, "messages": messages, "stream": False}
    async with httpx.AsyncClient(timeout=settings.OLLAMA_TIMEOUT) as client:
        res = await client.post(f"{settings.OLLAMA_URL.rstrip('/')}/api/chat", json=payload)
        if res.status_code == 404:
            raise OllamaModelMissing(settings.OLLAMA_MODEL)
        res.raise_for_status()
        return res.json()


@router.get("/health")
async def ai_health(current_user=Depends(get_current_user)):
    """Is Ollama reachable, and is the configured model actually pulled?"""
    base = settings.OLLAMA_URL.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(f"{base}/api/tags")
            r.raise_for_status()
        names = [m.get("name", "") for m in r.json().get("models", [])]
        want = settings.OLLAMA_MODEL
        has = any(n == want or n.split(":")[0] == want.split(":")[0] and (":" not in want or n == want) for n in names)
        return {"reachable": True, "url": base, "model": want, "model_installed": has, "installed": names,
                "hint": None if has else f"run: ollama pull {want}"}
    except Exception as e:  # noqa: BLE001
        return {"reachable": False, "url": base, "model": settings.OLLAMA_MODEL, "error": str(e),
                "hint": "start Ollama (ollama serve) or set OLLAMA_URL to where it is listening"}


# ─── Main Chat Endpoint ────────────────────────────────────────────────────────
@router.post("/chat")
async def ai_chat(
    payload: ChatRequest,
    request: Request,
    current_user=Depends(get_current_user),
):
    # Guardrail: "what's my IP" is answered from the real connection, never by the model.
    if is_my_ip_question(payload.message):
        return {"response": my_ip_answer(request), "guardrail": "my_ip"}

    now = datetime.now()
    date_str = now.strftime("%A, %B %d, %Y")
    time_str = now.strftime("%I:%M %p")
    date_injection = (
        f"CURRENT DATE AND TIME: Today is {date_str}, {time_str} (IST). "
        "This is the real current date — do not guess or approximate it.\n\n"
    )

    # ── Determine intent and extract IOCs from message ───────────────────────
    user_message = payload.message
    intent = classify_user_intent(user_message)
    iocs = extract_iocs(user_message)

    # ── Build system prompt ──────────────────────────────────────────────────
    # Priority: frontend-provided system_prompt > DEFAULT with live context appended
    base_system = payload.system_prompt or DEFAULT_SYSTEM_PROMPT

    # Append live context from frontend page (if provided)
    live_context_block = ""
    if payload.context:
        live_context_block = format_live_context(payload.context)
    if live_context_block:
        base_system += f"\n\n{'='*60}\nLIVE PLATFORM CONTEXT (use this data — do not invent values):\n{live_context_block}\n{'='*60}"

    # Append IOC hints if detected
    if iocs["cves"]:
        base_system += f"\n\nDETECTED CVEs IN QUERY: {', '.join(iocs['cves'])} — look these up and report CVSS score, affected systems, and patch availability."
    if iocs["ips"]:
        base_system += f"\n\nDETECTED IPs IN QUERY: {', '.join(iocs['ips'])} — assess reputation and whether these appear in the live alert data."

    # Inject intent hint for the model
    intent_hints = {
        "analyze_alert":    "The user wants a detailed technical analysis of an alert. Use the SOC format: Assessment → Evidence → Risk → Recommended Action → Next Step.",
        "analyze_incident": "The user wants incident analysis. Cover: what happened, attack chain, severity, containment status, and recommended next steps.",
        "recommend_action": "The user wants a concrete action recommendation. Be specific — name exact commands, settings, or steps.",
        "write_rule":       "The user wants a detection rule. Write syntactically correct Suricata/Sigma rules grounded in the actual IPs and ports from live context.",
        "cve_lookup":       "The user is asking about a CVE. Report: CVSS score, affected product/version, exploit availability, patch, and whether it's actively exploited.",
        "ip_lookup":        "The user wants IP reputation. Cover: threat score, known tags (scanner/botnet/tor), associated campaigns, and whether it appears in live alerts.",
        "threat_hunt":      "The user wants threat hunting guidance. Provide specific queries, log sources, and indicators to look for.",
    }
    if intent in intent_hints:
        base_system += f"\n\nCURRENT TASK TYPE: {intent_hints[intent]}"

    system = date_injection + base_system

    # ── Build message list ───────────────────────────────────────────────────
    messages = [{"role": "system", "content": system}]
    for m in (payload.history or []):
        messages.append({"role": m.role, "content": m.content})

    # ── Search injection (for models that can't do tool calling) ─────────────
    if needs_search(user_message):
        search_query = build_search_query(user_message, intent)
        search_results = await duckduckgo_search(search_query)
        search_context = format_search_results(search_results)

        # Check if search actually succeeded
        search_failed = (
            len(search_results) == 0
            or all("unavailable" in r.get("title", "").lower() for r in search_results)
        )

        yt_url = ""
        if any(w in user_message.lower() for w in ["youtube", "video", "watch"]):
            yt_query = re.sub(
                r"(find|search|get|show|give).{0,20}(youtube|video)", "",
                user_message, flags=re.IGNORECASE
            ).strip().strip("? ") or search_query
            yt_url = f"\n\nYouTube search link: https://www.youtube.com/results?search_query={yt_query.replace(' ', '+')}"

        if search_failed:
            search_note = (
                f"\n\n[Web search for '{search_query}' failed or returned no results. "
                "Do NOT hallucinate — tell the user you couldn't retrieve live data and "
                "answer only from your training knowledge, clearly labeling it as such.]"
            )
            messages.append({"role": "user", "content": user_message + search_note})
        else:
            enriched = (
                f"{user_message}\n\n"
                f"[Web search results for \"{search_query}\":\n{search_context}{yt_url}\n]\n\n"
                "Use the search results above to answer. If they include URLs, share them. "
                "For YouTube requests, always include the YouTube link. "
                "If search results don't answer the question, say so rather than guessing."
            )
            messages.append({"role": "user", "content": enriched})
    else:
        messages.append({"role": "user", "content": user_message})

    # ── Call Ollama ────────────────────────────────────────────────────────
    try:
        data = await call_ollama(messages)
        response_text = data.get("message", {}).get("content", "No response.")
    except OllamaModelMissing as e:
        return {"response": f"AEGIS-AI: model '{e}' is not installed on the Ollama server. Run: ollama pull {e}"}
    except (httpx.ConnectError, httpx.ConnectTimeout):
        return {
            "response": (
                f"AEGIS-AI is offline - Ollama is not reachable at {settings.OLLAMA_URL}. "
                "Start it with `ollama serve`, or set OLLAMA_URL in .env if it runs elsewhere (e.g. WSL host IP)."
            )
        }
    except httpx.ReadTimeout:
        return {"response": f"AEGIS-AI: the model took longer than {settings.OLLAMA_TIMEOUT}s (first load is slow). Try again."}
    except Exception as e:
        return {"response": f"AI service error: {str(e)}"}

    # ── Sanitize / recover from model confusion ────────────────────────────
    response_text = sanitize_model_response(response_text)

    # If model still produced JSON/tool schema, retry with explicit plain-text instruction
    if (response_text.strip().startswith("{")
            or "function web_search" in response_text
            or "```json" in response_text):
        messages[-1]["content"] = (
            f"{user_message}\n\n"
            "IMPORTANT: Answer in plain conversational text. Do not output JSON, "
            "tool calls, or code unless explicitly asked."
        )
        try:
            data = await call_ollama(messages)
            response_text = sanitize_model_response(
                data.get("message", {}).get("content", "Sorry, I couldn't process that.")
            )
        except Exception:
            response_text = "I encountered an issue generating a response. Please try again."

    return {"response": response_text}
