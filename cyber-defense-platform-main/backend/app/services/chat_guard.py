"""Deterministic answers for questions an LLM must never guess.

"What's my IP?" is answered from the actual connection the API sees, never by the model (which
would hallucinate or echo an address from live context). X-Forwarded-For is honoured only when the
immediate peer is a configured trusted proxy, so a client cannot spoof the answer."""
from __future__ import annotations

import ipaddress
import re

from app.core.config import settings

_MY_IP = re.compile(
    r"\b(?:my|our)\s+(?:(?:public|external|current|local|real|client|source)\s+)?ip(?:\s*(?:address|addr))?\b"
    r"|\b(?:what|which)\s+ip\s+am\s+i\b|\bwhat\s+am\s+i\s+connecting\s+from\b",
    re.I,
)
# requests that merely mention "my ip" but want something else go to the normal assistant
_NOT_A_LOOKUP = re.compile(
    r"\b(block|ban|unblock|whitelist|allowlist|blacklist|spoof|hide|mask|change|rotate|trace|hack|scan|"
    r"attack|ddos|dox|geolocate|vpn|proxy|reputation|abuse)\b", re.I)
_ANY_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def is_my_ip_question(message: str) -> bool:
    m = (message or "").strip()
    return bool(m) and len(m) <= 120 and bool(_MY_IP.search(m)) and not _NOT_A_LOOKUP.search(m) and not _ANY_IP.search(m)


def _norm(value: str):
    try:
        ip = ipaddress.ip_address((value or "").strip().strip("[]"))
    except ValueError:
        return None
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


def _trusted(ip) -> bool:
    for part in (settings.TRUSTED_PROXIES or "").split(","):
        part = part.strip()
        if part and ip in ipaddress.ip_network(part, strict=False):
            return True
    return False


def client_ip(request):
    """(ip, via_proxy). Walks X-Forwarded-For right-to-left, skipping trusted proxies."""
    peer = _norm(request.client.host if request.client else "")
    if peer is None or not _trusted(peer):
        return peer, False
    for hop in reversed([h for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]):
        ip = _norm(hop)
        if ip is None:
            break
        if not _trusted(ip):
            return ip, True
    return peer, False


def my_ip_answer(request) -> str:
    ip, via = client_ip(request)
    if ip is None:
        return "I couldn't determine your address: the API could not read a valid client IP for this connection."
    note = " (read from the trusted proxy's forwarding header)" if via else ""
    if ip.is_loopback:
        return (f"The API sees your connection as **{ip}** (localhost){note}. You're connecting from the same "
                "machine that runs the server, so that is not your network address. For your LAN address run "
                "`ipconfig`; for your public address run `(Invoke-RestMethod https://api.ipify.org)` in PowerShell.")
    if ip.is_private or ip.is_link_local:
        return (f"The API sees your connection as **{ip}**{note}, a private/LAN address. Your public IP is the "
                "address of your router or gateway and is not visible from inside the network.")
    return f"The API sees your connection as coming from your public IP **{ip}**{note}."
