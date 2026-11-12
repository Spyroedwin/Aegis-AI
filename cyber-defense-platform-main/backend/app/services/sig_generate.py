"""Evidence-grounded candidate generation.

A candidate is derived from what was actually observed for an incident (captured packets when
available, alert timing otherwise), never from a fixed template. An optional LLM may PROPOSE a
rule; the proposal is linted and validated exactly like every other candidate and can never
authorise itself."""
from __future__ import annotations

import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.evidence import EvidenceItem
from app.models.incident import Incident
from app.services import evidence as ev
from app.services import pcap as P
from app.services.sig_rules import RuleLintError, SID_MIN, lint_rule

log = logging.getLogger("aegis.siggen")
PLACEHOLDER_SID = SID_MIN
RATE_TYPES = {"brute_force", "port_scan", "dos"}
MIN_CONTENT = 8
MAX_CONTENT = 40


@dataclass
class Candidate:
    rule: str
    origin: str                       # evidence | llm
    rationale: dict = field(default_factory=dict)


def encode_content(b: bytes) -> str:
    """Suricata content string: printable ASCII literal, everything else (and `" ; \\ | :`) as |hex|."""
    out, hexrun = [], []
    def flush():
        if hexrun:
            out.append("|" + " ".join(hexrun) + "|"); hexrun.clear()
    for byte in b:
        if 32 <= byte <= 126 and chr(byte) not in '";\\|:':
            flush(); out.append(chr(byte))
        else:
            hexrun.append(f"{byte:02X}")
    flush()
    return "".join(out)


def longest_common_substring(payloads: list[bytes], lo: int = MIN_CONTENT, hi: int = MAX_CONTENT) -> bytes | None:
    if len(payloads) < 2:
        return None
    base = min(payloads, key=len)[:512]
    others = [p[:2048] for p in payloads if p is not base]
    for L in range(min(len(base), hi), lo - 1, -1):
        seen = set()
        for i in range(0, len(base) - L + 1):
            sub = base[i:i + L]
            if sub in seen:
                continue
            seen.add(sub)
            if all(sub in o for o in others):
                return sub
    return None


def benign_payload_corpus() -> list[bytes]:
    out = []
    for f in sorted((Path(settings.SIG_CORPUS_DIR) / "benign").glob("*.pcap")):
        try:
            for pk in P.read_packets(f):
                d = P.dissect(pk)
                if d and d.payload:
                    out.append(d.payload)
        except P.PcapError:
            continue
    return out


def _window_peak(times: list[float], window: float = 60.0) -> int:
    times = sorted(times)
    best, j = 0, 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def _msg(kind: str, incident_id: int, extra: str = "") -> str:
    return f"AEGIS evidence-derived {kind} (incident {incident_id}){extra}"


def _from_packets(pcaps: list[Path], src_ip: str, port: int | None, atype: str, incident_id: int) -> list[Candidate]:
    payloads, syn_times, dports = [], [], Counter()
    proto = "tcp"
    for f in pcaps:
        for pk in P.read_packets(f):
            d = P.dissect(pk)
            if not d or d.src != src_ip or d.dport is None:
                continue
            dports[d.dport] += 1
            if port is None or d.dport == port:
                proto = d.proto if d.proto in ("tcp", "udp") else proto
                if d.payload:
                    payloads.append(d.payload)
                if d.proto == "tcp" and d.flags is not None and (d.flags & 0x12) == 0x02:
                    syn_times.append(pk.ts)
    cands: list[Candidate] = []
    port = port or (dports.most_common(1)[0][0] if dports else None)
    dst = str(port) if port else "any"

    # 1) payload signature: longest content shared by every observed attack payload
    distinct = list({p: None for p in payloads})
    sub = longest_common_substring(distinct) if len(distinct) >= 2 else (
        distinct[0][:MAX_CONTENT] if len(distinct) == 1 and len(distinct[0]) >= MIN_CONTENT else None)
    if sub:
        benign = benign_payload_corpus()
        if not any(sub in b for b in benign):
            rule = (f'alert {proto} any any -> $HOME_NET {dst} (msg:"{_msg(atype, incident_id)}"; '
                    f'content:"{encode_content(sub)}"; classtype:attempted-recon; '
                    f'metadata:aegis_incident {incident_id}, aegis_origin evidence; sid:{PLACEHOLDER_SID}; rev:1;)')
            cands.append(Candidate(rule, "evidence", {
                "method": "common_payload", "content_bytes": len(sub), "payloads_seen": len(payloads),
                "distinct_payloads": len(distinct), "benign_conflict": False}))
        else:
            log.info("payload substring also present in benign corpus; falling back to rate signature")

    # 2) rate signature for volumetric/scan behaviour, parameters taken from the observed rate
    if atype in RATE_TYPES and syn_times:
        peak = _window_peak(syn_times, 60)
        floor = {"brute_force": 5, "port_scan": 15, "dos": 50}[atype]
        count = max(floor, int(peak * 0.5))
        if peak >= floor:
            dport = "any" if atype == "port_scan" else dst
            rule = (f'alert tcp any any -> $HOME_NET {dport} (msg:"{_msg(atype, incident_id, f" rate>={count}/60s")}"; '
                    f'flags:S,12; threshold:type both, track by_src, count {count}, seconds 60; '
                    f'classtype:attempted-recon; metadata:aegis_incident {incident_id}, aegis_origin evidence; '
                    f'sid:{PLACEHOLDER_SID}; rev:1;)')
            cands.append(Candidate(rule, "evidence", {
                "method": "observed_rate", "peak_syn_per_60s": peak, "threshold_count": count,
                "distinct_dst_ports": len(dports)}))
    return cands


async def build_candidates(db: AsyncSession, incident: Incident) -> tuple[list[Candidate], dict]:
    """Returns (candidates, evidence_summary). Empty candidates + summary['reason'] when evidence is insufficient."""
    alerts = await ev.incident_alerts(db, incident)
    if not alerts:
        return [], {"reason": "incident has no alerts"}
    atype = Counter(a.type for a in alerts).most_common(1)[0][0]
    src_ip = Counter(a.src_ip for a in alerts).most_common(1)[0][0]
    ports = [a.dst_port for a in alerts if a.dst_port]
    port = Counter(ports).most_common(1)[0][0] if ports else None
    items: list[EvidenceItem] = await ev.list_evidence(db, incident.id)
    if not items:
        carved = await ev.carve(db, incident, "siggen")
        items = [carved] if carved else []
    summary = {"incident_id": incident.id, "attack_type": atype, "src_ip": src_ip, "dst_port": port,
               "alerts": len(alerts), "evidence": [{"sha256": i.sha256, "packets": i.packets, "kind": i.kind} for i in items]}
    cands: list[Candidate] = []
    if items:
        intact = [Path(i.path) for i in items if ev.verify_item(i)]
        if len(intact) != len(items):
            summary["warning"] = "one or more evidence files failed their integrity check and were ignored"
        cands = _from_packets(intact, src_ip, port, atype, incident.id)
    else:
        summary["reason"] = ("no packet evidence for this incident: upload a PCAP (POST /incidents/{id}/evidence) "
                             "or configure PCAP_RING_DIR; signatures are not invented from alert metadata alone")
    if not cands and items:
        summary["reason"] = "packet evidence contained no stable payload or rate pattern for this attack type"
    if settings.SIG_LLM_ENABLED and items:
        c = await propose_with_llm(summary)
        if c:
            cands.append(c)
    return cands, summary


async def propose_with_llm(summary: dict) -> Candidate | None:
    """The LLM proposes ONE rule from a summary of the evidence. It is untrusted input: lint decides."""
    prompt = (
        "You write Suricata rules. Reply with exactly ONE rule on one line and nothing else. Constraints: action "
        "must be 'alert'; include msg, sid:9000000, rev:1; no pcre, lua, dataset, filestore; must contain a content "
        "of at least 8 bytes or a threshold; destination port must be specific.\n"
        f"Observed attack summary (JSON): {json.dumps({k: v for k, v in summary.items() if k != 'evidence'})}"
    )
    try:
        async with httpx.AsyncClient(timeout=settings.OLLAMA_TIMEOUT) as c:
            r = await c.post(f"{settings.OLLAMA_URL.rstrip('/')}/api/chat", json={
                "model": settings.OLLAMA_MODEL, "stream": False, "messages": [{"role": "user", "content": prompt}]})
            r.raise_for_status()
        text = r.json().get("message", {}).get("content", "")
    except Exception as e:  # noqa: BLE001
        log.warning("LLM proposal unavailable: %s", e)
        return None
    for line in text.splitlines():
        line = line.strip().strip("`")
        if line.startswith("alert "):
            line = re.sub(r"sid\s*:\s*\d+\s*;", f"sid:{PLACEHOLDER_SID};", line)
            try:
                lint_rule(line)
            except RuleLintError as e:
                log.info("LLM proposal rejected by lint: %s", e)
                return None
            return Candidate(line, "llm", {"method": "llm_proposal", "model": settings.OLLAMA_MODEL})
    return None
