"""Safe, lab-only active-response modules. They are reachable ONLY through the HITL queue
(executor -> run_pseudo_attack), the target must pass policy.validate_action() (LAB_CIDRS
for anything that probes), and each run is rate-limited, time-boxed and output-capped."""
from __future__ import annotations

import asyncio
import shutil
import socket
import time
from collections import deque

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.policy import in_lab, parse_ip, LAB_ONLY_ACTIONS

_sem = asyncio.Semaphore(2)
_recent: deque = deque(maxlen=10)
MAX_PER_MINUTE = 10
MAX_OUTPUT = 4000
RECON_PORTS = (21, 22, 23, 25, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8080)


def _res(ok: bool, msg: str, mode: str = "failed", detail=None) -> dict:
    return {"success": ok, "mode": mode, "message": msg[:MAX_OUTPUT], "detail": detail}


async def _proc(cmd: list[str], timeout: int) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        p.kill()
        return -1, "timed out"
    return p.returncode, out.decode(errors="replace")


def _probe_port(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=1):
            return True
    except OSError:
        return False


async def recon(ip: str) -> dict:
    loop = asyncio.get_running_loop()
    open_ports = [p for p, ok in zip(RECON_PORTS, await asyncio.gather(
        *[loop.run_in_executor(None, _probe_port, ip, p) for p in RECON_PORTS])) if ok]
    try:
        rdns = (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 3))[0]
    except Exception:  # noqa: BLE001
        rdns = None
    return _res(True, f"{ip}: reverse_dns={rdns}; open_ports={open_ports or 'none of the probed ports'}",
                "enforced", {"open_ports": open_ports, "reverse_dns": rdns})


async def _nmap(ip: str, args: list[str], timeout: int) -> dict:
    if not shutil.which("nmap"):
        return _res(False, "nmap is not installed on the backend host", "unsupported")
    rc, out = await _proc(["nmap", "-Pn", "--host-timeout", f"{timeout}s", *args, ip], timeout + 10)
    return _res(rc == 0, out, "enforced" if rc == 0 else "failed")


async def run_pseudo_attack(action: str, target: str, db: AsyncSession | None) -> dict:
    ip = parse_ip(target)
    if action in LAB_ONLY_ACTIONS and not in_lab(ip):       # belt and braces
        return _res(False, f"{ip} is outside LAB_CIDRS", "rejected")
    now = time.monotonic()
    while _recent and now - _recent[0] > 60:
        _recent.popleft()
    if len(_recent) >= MAX_PER_MINUTE:
        return _res(False, "pseudo-attack rate limit reached (10/min)", "rejected")
    _recent.append(now)
    async with _sem:
        if action == "recon":
            return await recon(str(ip))
        if action == "fingerprint":
            return await _nmap(str(ip), ["-sV", "--version-light", "-T3", "--max-rate", "50", "-p", "22,80,443,445,3389"], 60)
        if action == "counter_scan":
            return await _nmap(str(ip), ["-sT", "-T3", "--max-rate", "50", "--top-ports", "100"], 90)
        if action == "attribution_tracer":
            from app.services.attribution import attribute
            if db is None:
                return _res(False, "no database session", "failed")
            data = await attribute(str(ip), db)
            h = data["history"]
            return _res(True, f"{ip}: tor_exit={data['tor_exit']['is_exit']} rdns={data['reverse_dns']} "
                              f"alerts={h['alert_count']} types={h['attack_types']}", "enforced", data)
        if action == "honeypot_redirect":  # handled by the executor's firewall path, never here
            return _res(False, "honeypot_redirect is a firewall action", "unsupported")
    return _res(False, f"unsupported pseudo action {action}", "unsupported")
