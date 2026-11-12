"""
Allowlisted response executor.

Principles (from the audit):
  * Only actions in policy.ALL_ACTIONS run; anything else fails closed.
  * Targets are validated by policy.validate_action() here AGAIN, even though callers did it.
  * success=True is returned only after the control is independently re-checked
    (iptables -C / netsh show rule). Dry-run and unsupported are never reported as success.
  * Every enforced block gets a TTL and is rolled back by expire_responses().
  * Every execution is persisted (ResponseRecord) and written to the hash-chained audit log.

Enforcement backends: Linux iptables (opt-in, AEGIS_ENFORCE=true, needs root) and Windows netsh.
Isolation here is network-level quarantine at the enforcement point (INPUT/OUTPUT/FORWARD);
true endpoint isolation needs an agent on the host and is not claimed.
"""
from __future__ import annotations

import asyncio
import logging
import platform
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.policy import ALL_ACTIONS, PSEUDO_ACTIONS, PolicyError, validate_action
from app.models.response_record import ResponseRecord
from app.services.audit import audit
from app.services.websocket_manager import manager

LOG_DIR = Path("app/logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)
logger = logging.getLogger("response_executor")
if not any(isinstance(h, logging.FileHandler) for h in logger.handlers):
    _fh = logging.FileHandler(LOG_DIR / "responses.log")
    _fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(_fh)
logger.setLevel(logging.INFO)

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
ENFORCE_LINUX = IS_LINUX and settings.AEGIS_ENFORCE
ENFORCING = ENFORCE_LINUX or IS_WINDOWS
ENFORCED_ACTIONS = {"block_ip", "rate_limit", "isolate_host", "honeypot_redirect"}


def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return -1, "command timed out"
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def _safe(ip: str) -> str:
    return re.sub(r"[^0-9a-zA-Z]", "_", ip)


# ── Linux (iptables) ──────────────────────────────────────────────────────────
def _rules_for(action: str, ip: str) -> list[list[str]]:
    """iptables rule specs (without -A/-I/-D/-C) for an action."""
    tag = ["-m", "comment", "--comment", f"aegis:{action}"]
    drop_in = ["INPUT", "-s", ip, *tag, "-j", "DROP"]
    drop_out = ["OUTPUT", "-d", ip, *tag, "-j", "DROP"]
    if action == "block_ip":
        return [drop_in, drop_out]
    if action == "isolate_host":
        return [drop_in, drop_out, ["FORWARD", "-s", ip, *tag, "-j", "DROP"], ["FORWARD", "-d", ip, *tag, "-j", "DROP"]]
    if action == "rate_limit":
        return [["INPUT", "-s", ip, *tag, "-m", "hashlimit", "--hashlimit-above", f"{settings.RATE_LIMIT_PPS}/sec",
                 "--hashlimit-mode", "srcip", "--hashlimit-name", f"aegis_{_safe(ip)}"[:15], "-j", "DROP"]]
    raise ValueError(action)


def _ipt(ip: str) -> str:
    return "ip6tables" if ":" in ip else "iptables"


def _linux_apply(action: str, ip: str) -> tuple[bool, bool, str]:
    """returns (applied, verified, output)"""
    out = []
    for rule in _rules_for(action, ip):
        if _run([_ipt(ip), "-C", *rule])[0] != 0:
            rc, o = _run([_ipt(ip), "-I", *rule])
            if rc != 0:
                return False, False, f"{rule[0]}: {o}"
            out.append(f"{rule[0]} ok")
    verified = all(_run([_ipt(ip), "-C", *r])[0] == 0 for r in _rules_for(action, ip))
    return True, verified, "; ".join(out) or "rules already present"


def _linux_remove(action: str, ip: str) -> tuple[bool, str]:
    for rule in _rules_for(action, ip):
        while _run([_ipt(ip), "-C", *rule])[0] == 0:
            rc, o = _run([_ipt(ip), "-D", *rule])
            if rc != 0:
                return False, o
    gone = all(_run([_ipt(ip), "-C", *r])[0] != 0 for r in _rules_for(action, ip))
    return gone, "removed" if gone else "rule still present after delete"


# ── Windows (netsh) ───────────────────────────────────────────────────────────
def _win_name(action: str, ip: str, d: str) -> str:
    return f"AEGIS_{action.upper()}_{_safe(ip)}_{d}"


def _win_apply(action: str, ip: str) -> tuple[bool, bool, str]:
    if action == "rate_limit":
        if not settings.RATE_LIMIT_FALLBACK_BLOCK:
            return False, False, "Windows Firewall cannot rate-limit; set RATE_LIMIT_FALLBACK_BLOCK=true to block instead"
        action = "block_ip"
    out = []
    for d, direction in (("IN", "in"), ("OUT", "out")):
        rc, o = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={_win_name(action, ip, d)}",
                      f"dir={direction}", "action=block", f"remoteip={ip}", "enable=yes", "profile=any"])
        if rc != 0:
            return False, False, o
        out.append(d)
    verified = all(_run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={_win_name(action, ip, d)}"])[0] == 0
                   for d in ("IN", "OUT"))
    return True, verified, "Windows Firewall rules added: " + ",".join(out)


def _win_remove(action: str, ip: str) -> tuple[bool, str]:
    if action == "rate_limit" and settings.RATE_LIMIT_FALLBACK_BLOCK:
        action = "block_ip"
    for d in ("IN", "OUT"):
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={_win_name(action, ip, d)}"])
    gone = all(_run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={_win_name(action, ip, d)}"])[0] != 0
               for d in ("IN", "OUT"))
    return gone, "removed" if gone else "rule still present after delete"


# ── honeypot redirect (Linux nat) ─────────────────────────────────────────────
def _redirect_rule(ip: str) -> list[str]:
    dest = settings.HONEYPOT_REDIRECT_TO
    return ["PREROUTING", "-t", "nat", "-s", ip, "-m", "comment", "--comment", "aegis:honeypot_redirect",
            "-j", "DNAT", "--to-destination", dest]


def _redirect_apply(ip: str) -> tuple[bool, bool, str]:
    if not ENFORCE_LINUX:
        return False, False, "honeypot_redirect requires Linux with AEGIS_ENFORCE=true"
    if not settings.HONEYPOT_REDIRECT_TO:
        return False, False, "HONEYPOT_REDIRECT_TO is not configured"
    r = _redirect_rule(ip)
    chain, rest = r[0], r[1:]
    if _run(["iptables", "-t", "nat", "-C", chain, *rest[2:]])[0] != 0:
        rc, o = _run(["iptables", "-t", "nat", "-I", chain, *rest[2:]])
        if rc != 0:
            return False, False, o
    ok = _run(["iptables", "-t", "nat", "-C", chain, *rest[2:]])[0] == 0
    return True, ok, f"traffic from {ip} redirected to {settings.HONEYPOT_REDIRECT_TO}"


def _redirect_remove(ip: str) -> tuple[bool, str]:
    r = _redirect_rule(ip)
    chain, rest = r[0], r[1:]
    while _run(["iptables", "-t", "nat", "-C", chain, *rest[2:]])[0] == 0:
        rc, o = _run(["iptables", "-t", "nat", "-D", chain, *rest[2:]])
        if rc != 0:
            return False, o
    return True, "removed"


def _apply(action: str, ip: str) -> tuple[bool, bool, str]:
    if action == "honeypot_redirect":
        return _redirect_apply(ip)
    if ENFORCE_LINUX:
        return _linux_apply(action, ip)
    if IS_WINDOWS:
        return _win_apply(action, ip)
    return False, False, "enforcement disabled (set AEGIS_ENFORCE=true on Linux, run as root)"


def _remove(action: str, ip: str) -> tuple[bool, str]:
    if action == "honeypot_redirect":
        return _redirect_remove(ip)
    if ENFORCE_LINUX:
        return _linux_remove(action, ip)
    if IS_WINDOWS:
        return _win_remove(action, ip)
    return True, "nothing was enforced"


# kept for backwards compatibility with the unblock endpoint
def unblock_ip_firewall(ip: str, action_label: str = "block_ip") -> dict:
    ok, msg = _remove(action_label, ip)
    return {"success": ok, "message": msg}


def list_aegis_rules() -> list[str]:
    if ENFORCE_LINUX:
        rc, out = _run(["iptables", "-S"])
        return [l for l in out.splitlines() if "aegis:" in l]
    if IS_WINDOWS:
        rc, out = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"])
        return [l for l in out.splitlines() if "AEGIS_" in l]
    return []


# ── main executor ─────────────────────────────────────────────────────────────
async def execute_response(action: str, target: str, risk_score: float, attack_type: str = "unknown",
                           approved_by: str = "system", hitl_id: int | None = None,
                           db: AsyncSession | None = None) -> dict:
    ts = datetime.now(timezone.utc)
    result = {"action": action, "target": target, "risk_score": risk_score, "attack_type": attack_type,
              "approved_by": approved_by, "timestamp": ts.isoformat(), "hitl_id": hitl_id,
              "success": False, "verified": False, "mode": "failed", "message": ""}
    expires = None

    try:
        target = validate_action(action, target)          # fail closed
        result["target"] = target
    except PolicyError as e:
        result.update(mode="rejected", message=f"policy: {e}")
        return await _finish(result, db, expires, approved_by)

    if action == "none":
        result.update(success=True, verified=True, mode="enforced", message="no action required")
    elif action == "alert_admin":
        result.update(success=True, verified=True, mode="enforced",
                      message=f"admin alerted: {attack_type} from {target} (risk={risk_score:.2f}); no network change")
        logger.warning("ADMIN ALERT %s from %s risk=%.3f by=%s", attack_type, target, risk_score, approved_by)
    elif action in ENFORCED_ACTIONS:
        applied, verified, out = await asyncio.to_thread(_apply, action, target)
        if applied and verified:
            expires = ts + timedelta(minutes=settings.RESPONSE_TTL_MINUTES)
            result.update(success=True, verified=True, mode="enforced", message=out)
        elif applied:
            result.update(mode="failed", message=f"applied but NOT verified: {out}")
        elif not ENFORCING or "disabled" in out:
            result.update(mode="dry_run", message=out)
        else:
            result.update(mode="failed", message=out)
    elif action in PSEUDO_ACTIONS:
        from app.services.pseudo_attacks import run_pseudo_attack
        r = await run_pseudo_attack(action, target, db)
        result.update(success=r["success"], verified=r["success"], mode=("enforced" if r["success"] else r["mode"]),
                      message=r["message"], detail=r.get("detail"))
    else:  # unreachable thanks to policy, kept as a hard stop
        result.update(mode="unsupported", message=f"unsupported action '{action}'")
    return await _finish(result, db, expires, approved_by)


async def _finish(result: dict, db, expires, approved_by) -> dict:
    logger.info("response action=%s target=%s mode=%s success=%s verified=%s | %s", result["action"],
                result["target"], result["mode"], result["success"], result["verified"], result["message"])
    rec = None
    if db is not None:
        rec = ResponseRecord(hitl_id=result.get("hitl_id"), action=result["action"], target=result["target"],
                             mode=result["mode"], success=result["success"], verified=result["verified"],
                             approved_by=approved_by, output=str(result["message"])[:4000], expires_at=expires)
        db.add(rec)
        await db.commit()
        await audit(db, approved_by, "response.execute", target=f"{result['action']}:{result['target']}",
                    outcome="ok" if result["success"] else result["mode"],
                    detail={"hitl_id": result.get("hitl_id"), "verified": result["verified"],
                            "message": str(result["message"])[:500], "record_id": rec.id})
        result["record_id"] = rec.id
    await manager.broadcast({"event": "response_executed", "action": result["action"], "target": result["target"],
                             "attack_type": result["attack_type"], "risk_score": result["risk_score"],
                             "success": result["success"], "mode": result["mode"], "message": result["message"],
                             "approved_by": approved_by, "timestamp": result["timestamp"]})
    return result


async def rollback_record(db: AsyncSession, rec: ResponseRecord, actor: str, reason: str) -> dict:
    if rec.rolled_back_at is not None:
        return {"success": True, "message": "already rolled back"}
    ok, msg = await asyncio.to_thread(_remove, rec.action, rec.target)
    if ok:
        rec.rolled_back_at = datetime.now(timezone.utc)
    rec.rollback_output = msg[:2000]
    await db.commit()
    await audit(db, actor, "response.rollback", target=f"{rec.action}:{rec.target}",
                outcome="ok" if ok else "failed", detail={"record_id": rec.id, "reason": reason, "message": msg[:300]})
    return {"success": ok, "message": msg}


async def expire_responses(db: AsyncSession) -> int:
    """Roll back every enforced action whose TTL has passed. Returns how many were rolled back."""
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(ResponseRecord).where(
        ResponseRecord.mode == "enforced", ResponseRecord.rolled_back_at.is_(None),
        ResponseRecord.expires_at.is_not(None)))).scalars().all()
    n = 0
    for r in rows:
        exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)
        if exp <= now and r.action in ENFORCED_ACTIONS:
            if (await rollback_record(db, r, "system", "ttl expired"))["success"]:
                n += 1
    return n
