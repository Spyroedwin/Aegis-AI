"""In-memory sliding-window limiter with exponential lockout, for auth endpoints.
Single-process only; swap the dicts for Redis if you run several workers."""
import time
from collections import defaultdict, deque

from fastapi import HTTPException

WINDOW_S = 300
MAX_FAILURES = 5
BASE_LOCK_S = 30
MAX_LOCK_S = 3600

_fails: dict[str, deque] = defaultdict(deque)
_locked_until: dict[str, float] = {}
_strikes: dict[str, int] = defaultdict(int)


def _keys(username: str, ip: str):
    return (f"u:{(username or '').lower()}", f"ip:{ip}")


def check(username: str, ip: str):
    now = time.monotonic()
    for k in _keys(username, ip):
        until = _locked_until.get(k, 0)
        if until > now:
            raise HTTPException(status_code=429, detail="Too many failed attempts",
                                headers={"Retry-After": str(int(until - now) + 1)})


def failure(username: str, ip: str):
    now = time.monotonic()
    for k in _keys(username, ip):
        q = _fails[k]
        q.append(now)
        while q and now - q[0] > WINDOW_S:
            q.popleft()
        if len(q) >= MAX_FAILURES:
            _strikes[k] += 1
            _locked_until[k] = now + min(MAX_LOCK_S, BASE_LOCK_S * 2 ** (_strikes[k] - 1))
            q.clear()


def success(username: str, ip: str):
    for k in _keys(username, ip):
        _fails.pop(k, None)
        _strikes.pop(k, None)
        _locked_until.pop(k, None)


def reset_all():  # tests
    _fails.clear(); _locked_until.clear(); _strikes.clear()
