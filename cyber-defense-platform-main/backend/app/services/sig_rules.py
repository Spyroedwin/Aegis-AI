"""Rule parsing, linting and Suricata validation/replay helpers (no DB access)."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from app.core.config import settings

SID_MIN = 9_000_000
SID_MAX = 9_999_999
_RULE_RE = re.compile(r"^alert\s+(tcp|udp|ip|icmp|http|dns|tls)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s+\((.*)\)\s*$", re.S)
FORBIDDEN_KEYWORDS = {"lua", "luajit", "filestore", "dataset", "datarep", "pcre", "tag", "xbits", "flowint", "iprep"}
MAX_RULE_LEN = 1024


class RuleLintError(ValueError):
    pass


def _options(body: str) -> list[tuple[str, str | None]]:
    """Split suricata options on ';' honouring quotes and backslash escapes."""
    opts, cur, quoted, esc = [], [], False, False
    for ch in body:
        if esc:
            cur.append(ch); esc = False
        elif ch == "\\":
            cur.append(ch); esc = True
        elif ch == '"':
            cur.append(ch); quoted = not quoted
        elif ch == ";" and not quoted:
            opts.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        opts.append("".join(cur).strip())
    out = []
    for o in opts:
        k, _, v = o.partition(":")
        out.append((k.strip(), v.strip() if _ else None))
    return out


def _content_len(value: str) -> int:
    v = value.strip().strip('"')
    n, hexmode = 0, False
    for part in re.split(r"(\|[0-9A-Fa-f \t]*\|)", v):
        if part.startswith("|") and part.endswith("|") and len(part) >= 2:
            n += len(part.replace("|", "").replace(" ", "")) // 2
        else:
            n += len(part)
    return n


def lint_rule(rule: str) -> dict:
    """Static policy checks BEFORE the IDS ever sees the rule. Raises RuleLintError."""
    rule = rule.strip()
    if "\n" in rule or "\r" in rule:
        raise RuleLintError("rule must be a single line")
    if len(rule) > MAX_RULE_LEN:
        raise RuleLintError("rule too long")
    m = _RULE_RE.match(rule)
    if not m:
        raise RuleLintError("only 'alert <proto> <src> <sport> -> <dst> <dport> (...)' rules are accepted "
                            "(drop/reject/pass and malformed rules are refused)")
    proto, src, sport, dst, dport, body = m.groups()
    opts = _options(body)
    keys = [k for k, _ in opts]
    bad = FORBIDDEN_KEYWORDS & set(keys)
    if bad:
        raise RuleLintError(f"forbidden keyword(s): {sorted(bad)}")
    d = dict(opts)
    for need in ("msg", "sid", "rev"):
        if need not in d:
            raise RuleLintError(f"missing required option '{need}'")
    try:
        sid = int(d["sid"])
    except (TypeError, ValueError):
        raise RuleLintError("sid must be an integer")
    if not SID_MIN <= sid <= SID_MAX:
        raise RuleLintError(f"sid {sid} outside the local range {SID_MIN}-{SID_MAX}")
    contents = [v for k, v in opts if k == "content" and v]
    has_threshold = "threshold" in d or "detection_filter" in d
    specific = bool(contents) or has_threshold or "flags" in d or dport not in ("any", "$ANY")
    if src == "any" and dst == "any" and sport == "any" and dport == "any" and not (contents or has_threshold):
        raise RuleLintError("catch-all rule (any any -> any any) without content/threshold is refused")
    if not specific:
        raise RuleLintError("rule is not specific enough (needs a content match, threshold, flags or a destination port)")
    for c in contents:
        if _content_len(c) < 6 and not has_threshold:
            raise RuleLintError("content match shorter than 6 bytes would match benign traffic")
    return {"proto": proto, "sid": sid, "dst_port": dport, "contents": len(contents), "threshold": has_threshold}


def with_ids(rule: str, sid: int, rev: int) -> str:
    rule = re.sub(r"sid\s*:\s*\d+\s*;", f"sid:{sid};", rule)
    return re.sub(r"rev\s*:\s*\d+\s*;", f"rev:{rev};", rule)


def rule_fingerprint(rule: str) -> str:
    """Hash of the rule with sid/rev/metadata/msg removed, so identical logic re-generated later is recognised."""
    r = re.sub(r"\b(sid|rev|metadata|msg)\s*:[^;]*;", "", rule)
    return hashlib.sha256(re.sub(r"\s+", " ", r).strip().encode()).hexdigest()


# ── Suricata runners ──────────────────────────────────────────────────────────
_WIN_PATH = re.compile(r"^([A-Za-z]):[\\/](.*)$")


def engine_prefix() -> list[str]:
    return shlex.split(settings.SURICATA_EXEC_PREFIX, posix=False) if settings.SURICATA_EXEC_PREFIX else []


def to_engine_path(p) -> str:
    """Translate a Windows path to its WSL mount when the engine runs inside WSL; otherwise unchanged."""
    s = str(p)
    m = _WIN_PATH.match(s)
    if engine_prefix() and m:
        return f"/mnt/{m.group(1).lower()}/" + m.group(2).replace("\\", "/")
    return s


def engine_which(binary: str) -> bool:
    """Is `binary` runnable where the engine lives (locally, or inside the WSL distro)?"""
    pre = engine_prefix()
    if not pre:
        return shutil.which(binary) is not None
    rc, _ = _run([*pre, "sh", "-c", f"command -v {shlex.quote(binary)}"], timeout=30)
    return rc == 0


def suricata_available() -> bool:
    return engine_which(settings.SURICATA_BIN)


def _run(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    except OSError as e:
        return -1, str(e)


# Throwaway validation/replay processes share suricata.yaml with the LIVE engine. If unix-command is enabled
# there, each of them (re)creates the command socket and orphans the running engine's - after which every
# reload fails with "connection refused". They must never touch it.
ISOLATION_ARGS = ["--set", "unix-command.enabled=no"]


def suricata_test(rules_text: str) -> dict:
    """`suricata -T` on the rules in isolation (-S loads ONLY this file)."""
    with tempfile.TemporaryDirectory() as d:
        rf = Path(d) / "candidate.rules"
        rf.write_text(rules_text.rstrip() + "\n")
        rc, out = _run([*engine_prefix(), settings.SURICATA_BIN, "-T", "-c", settings.SURICATA_CONFIG,
                        *ISOLATION_ARGS, "-S", to_engine_path(rf), "-l", to_engine_path(d)])
    loaded = re.search(r"(\d+) rules successfully loaded, (\d+) rules failed", out)
    ok = rc == 0 and (not loaded or loaded.group(2) == "0")
    errs = [l.strip() for l in out.splitlines() if l.startswith(("E:", "W:")) or "<Error>" in l][:6]
    return {"ok": ok, "rules_loaded": int(loaded.group(1)) if loaded else None,
            "rules_failed": int(loaded.group(2)) if loaded else None, "errors": errs, "output_tail": out[-400:]}


def suricata_replay(rules_text: str, pcap: Path, sid: int) -> dict:
    """Replay one pcap with ONLY the candidate rules; count alerts for `sid`."""
    with tempfile.TemporaryDirectory() as d:
        rf = Path(d) / "candidate.rules"
        rf.write_text(rules_text.rstrip() + "\n")
        t0 = time.perf_counter()
        rc, out = _run([*engine_prefix(), settings.SURICATA_BIN, "-c", settings.SURICATA_CONFIG, *ISOLATION_ARGS,
                        "-S", to_engine_path(rf), "-r", to_engine_path(pcap), "-l", to_engine_path(d), "-k", "none"], timeout=300)
        dt = time.perf_counter() - t0
        hits, other = 0, 0
        eve = Path(d) / "eve.json"
        if eve.exists():
            for line in eve.read_text().splitlines():
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("event_type") == "alert":
                    if e.get("alert", {}).get("signature_id") == sid:
                        hits += 1
                    else:
                        other += 1
    pk = re.search(r"read 1 file, (\d+) packets", out)
    return {"ok": rc == 0, "alerts": hits, "other_alerts": other, "seconds": round(dt, 3),
            "packets": int(pk.group(1)) if pk else None}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
