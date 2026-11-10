"""
app/services/response_executor.py

Executes approved defence actions using Windows Firewall (netsh).
All actions are logged to app/logs/responses.log and broadcast
over WebSocket so the dashboard reflects them in real time.

Actions supported:
  block_ip       — blocks all inbound + outbound traffic from/to target IP
  isolate_host   — same as block_ip (full isolation)
  rate_limit     — Windows has no native rate limit; we block instead + flag it
  alert_admin    — no firewall change; logs + broadcasts only
  counter_scan   — HITL-only placeholder (never auto-executes)
  none           — no-op
"""

import asyncio
import logging
import os
import re
import subprocess
import platform
from datetime import datetime, timezone
from pathlib import Path

from app.services.websocket_manager import manager

# ── logging ──────────────────────────────────────────────────────────────────
LOG_DIR = Path("app/logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("response_executor")
file_handler = logging.FileHandler(LOG_DIR / "responses.log")
file_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
logger.addHandler(file_handler)
logger.setLevel(logging.INFO)

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
# Linux enforcement is opt-in: set AEGIS_ENFORCE=true (needs root / CAP_NET_ADMIN).
ENFORCE_LINUX = IS_LINUX and os.getenv("AEGIS_ENFORCE", "false").lower() == "true"
_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$")


def _iptables(ip: str, add: bool) -> dict:
    """INPUT+OUTPUT DROP for one validated IP (idempotent via -C check)."""
    if not _IP_RE.match(ip or ""):
        return {"success": False, "message": f"Refusing to act on invalid target {ip!r}"}
    binary = "ip6tables" if ":" in ip else "iptables"
    ok, out = True, []
    for chain, flag in (("INPUT", "-s"), ("OUTPUT", "-d")):
        rule = [chain, flag, ip, "-j", "DROP"]
        exists = _run([binary, "-C", *rule])[0] == 0
        if add and not exists:
            rc, o = _run([binary, "-I", *rule])
        elif not add and exists:
            rc, o = _run([binary, "-D", *rule])
        else:
            rc, o = 0, "already in desired state"
        ok = ok and rc == 0
        out.append(f"{chain}: {o or 'ok'}")
    verb = ("Blocked" if add else "Unblocked") if ok else ("FAILED to block" if add else "FAILED to unblock")
    return {"success": ok, "message": f"{verb} {ip} via iptables - " + " | ".join(out)}

# ── firewall helpers ──────────────────────────────────────────────────────────

def _rule_name(action: str, ip: str) -> str:
    """Deterministic rule name so we can delete it later."""
    safe_ip = ip.replace(".", "_").replace(":", "_")
    return f"AEGIS_{action.upper()}_{safe_ip}"


def _run(cmd: list[str]) -> tuple[int, str]:
    """Run a shell command, return (returncode, combined output)."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.returncode, (result.stdout + result.stderr).strip()
    except subprocess.TimeoutExpired:
        return -1, "Command timed out"
    except Exception as e:
        return -1, str(e)


def block_ip_firewall(ip: str, action_label: str = "block_ip") -> dict:
    """
    Add Windows Firewall rules to drop all traffic to/from an IP.
    Returns {"success": bool, "message": str}
    """
    if ENFORCE_LINUX:
        return _iptables(ip, add=True)
    if not IS_WINDOWS:
        # Dev/Linux fallback — log only, don't actually touch iptables
        msg = f"[DEV MODE] Would block {ip} via firewall (non-Windows, skipping)"
        logger.info(msg)
        return {"success": True, "message": msg, "dev_mode": True}

    rule_name = _rule_name(action_label, ip)
    results = []

    # Block inbound
    rc_in, out_in = _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}_IN",
        "dir=in",
        "action=block",
        f"remoteip={ip}",
        "enable=yes",
        "profile=any"
    ])
    results.append(("inbound", rc_in, out_in))

    # Block outbound
    rc_out, out_out = _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}_OUT",
        "dir=out",
        "action=block",
        f"remoteip={ip}",
        "enable=yes",
        "profile=any"
    ])
    results.append(("outbound", rc_out, out_out))

    success = all(rc == 0 for _, rc, _ in results)
    detail = " | ".join(f"{d}: {o}" for d, _, o in results)
    msg = f"{'Blocked' if success else 'FAILED to block'} {ip} via Windows Firewall — {detail}"
    logger.info(msg)
    return {"success": success, "message": msg}


def unblock_ip_firewall(ip: str, action_label: str = "block_ip") -> dict:
    """Remove firewall rules for an IP (undo a block)."""
    if ENFORCE_LINUX:
        return _iptables(ip, add=False)
    if not IS_WINDOWS:
        msg = f"[DEV MODE] Would unblock {ip} (non-Windows, skipping)"
        logger.info(msg)
        return {"success": True, "message": msg, "dev_mode": True}

    rule_name = _rule_name(action_label, ip)
    results = []

    for direction in ["IN", "OUT"]:
        rc, out = _run([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}_{direction}"
        ])
        results.append((direction, rc, out))

    success = all(rc == 0 for _, rc, _ in results)
    msg = f"{'Unblocked' if success else 'FAILED to unblock'} {ip}"
    logger.info(msg)
    return {"success": success, "message": msg}


def list_aegis_rules() -> list[str]:
    """Return all active AEGIS firewall rules (for the dashboard CVE/rules panel)."""
    if not IS_WINDOWS:
        return []
    rc, out = _run([
        "netsh", "advfirewall", "firewall", "show", "rule", "name=all"
    ])
    lines = out.splitlines()
    return [l for l in lines if "AEGIS_" in l]


# ── main executor ─────────────────────────────────────────────────────────────

async def execute_response(
    action: str,
    target: str,
    risk_score: float,
    attack_type: str = "unknown",
    approved_by: str = "system",
    hitl_id: int = None,
) -> dict:
    """
    Execute a defence action and broadcast the result over WebSocket.

    Parameters
    ----------
    action      : one of block_ip | isolate_host | rate_limit | alert_admin | none
    target      : IP address of the attacker/suspect host
    risk_score  : 0.0–1.0 from the decision engine
    attack_type : alert classification label
    approved_by : username of the operator who approved (or "auto")
    hitl_id     : HITL queue row id, if applicable
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    result = {
        "action":      action,
        "target":      target,
        "risk_score":  risk_score,
        "attack_type": attack_type,
        "approved_by": approved_by,
        "timestamp":   timestamp,
        "hitl_id":     hitl_id,
        "success":     False,
        "message":     "",
    }

    logger.info(
        "Executing response | action=%s target=%s risk=%.3f approved_by=%s",
        action, target, risk_score, approved_by
    )

    # ── action dispatch ───────────────────────────────────────────────────────
    if action == "none":
        result["success"] = True
        result["message"] = "No action required"

    elif action in ("block_ip", "rate_limit"):
        # rate_limit falls back to block on Windows — no native throttle
        fw = await asyncio.to_thread(block_ip_firewall, target, "block_ip")
        result["success"] = fw["success"]
        result["message"] = fw["message"]
        if action == "rate_limit" and fw.get("dev_mode") is None:
            result["message"] += " (rate_limit → block on Windows)"

    elif action == "isolate_host":
        fw = await asyncio.to_thread(block_ip_firewall, target, "isolate_host")
        result["success"] = fw["success"]
        result["message"] = fw["message"]

    elif action == "alert_admin":
        result["success"] = True
        result["message"] = (
            f"Admin alerted: {attack_type} from {target} "
            f"(risk={risk_score:.2f}). No firewall change applied."
        )
        logger.warning(
            "ADMIN ALERT: %s from %s | risk=%.3f | approved_by=%s",
            attack_type, target, risk_score, approved_by
        )

    elif action == "counter_scan":
        # Never auto-executes — always HITL. Placeholder for future implementation.
        result["success"] = True
        result["message"] = (
            f"Counter-scan acknowledged for {target}. "
            "Manual investigation required — no automated action taken."
        )

    else:
        result["success"] = False
        result["message"] = f"Unknown action: {action}"
        logger.warning("Unknown action requested: %s", action)

    # ── broadcast result to dashboard ─────────────────────────────────────────
    await manager.broadcast({
        "event":       "response_executed",
        "action":      action,
        "target":      target,
        "attack_type": attack_type,
        "risk_score":  risk_score,
        "success":     result["success"],
        "message":     result["message"],
        "approved_by": approved_by,
        "timestamp":   timestamp,
    })

    logger.info(
        "Response result | success=%s | %s",
        result["success"], result["message"]
    )
    return result