"""Server-side action/target policy. Every path that can queue or execute a response
goes through here, and the executor re-checks it (defence in depth, fail closed)."""
from __future__ import annotations

import ipaddress
import socket
from functools import lru_cache

from app.core.config import settings

DEFENSIVE_ACTIONS = {"block_ip", "rate_limit", "isolate_host", "alert_admin", "none"}
PSEUDO_ACTIONS = {"fingerprint", "recon", "counter_scan", "attribution_tracer", "honeypot_redirect"}
LAB_ONLY_ACTIONS = {"fingerprint", "recon", "counter_scan"}   # actively touch the target
ALL_ACTIONS = DEFENSIVE_ACTIONS | PSEUDO_ACTIONS


class PolicyError(ValueError):
    pass


def parse_ip(value: str) -> ipaddress._BaseAddress:
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        raise PolicyError(f"'{value}' is not a valid IP address (hostnames/CIDRs are not accepted)")


def _nets(csv: str):
    out = []
    for part in (csv or "").split(","):
        part = part.strip()
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return out


@lru_cache(maxsize=1)
def _local_addresses() -> frozenset:
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addrs.add(info[4][0])
    except OSError:
        pass
    return frozenset(addrs)


def is_protected(ip) -> str | None:
    """Return the reason this address must never be acted on, else None."""
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    if str(ip) in _local_addresses():
        return "this server"
    for n in _nets(settings.PROTECTED_IPS):
        if ip in n:
            return f"protected asset ({n})"
    return None


def in_lab(ip) -> bool:
    return any(ip in n for n in _nets(settings.LAB_CIDRS))


def validate_action(action: str, target: str) -> str:
    """Validate (action, target); returns the normalised target or raises PolicyError."""
    if action not in ALL_ACTIONS:
        raise PolicyError(f"unknown action '{action}'")
    if action == "none":
        return target
    ip = parse_ip(target)
    reason = is_protected(ip)
    if reason:
        raise PolicyError(f"target {ip} is {reason} and can never be a response target")
    if action in LAB_ONLY_ACTIONS and not in_lab(ip):
        raise PolicyError(f"'{action}' actively probes its target and is restricted to LAB_CIDRS; {ip} is outside the lab")
    return str(ip)
