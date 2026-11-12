"""Tamper-evident audit logging.

    await audit(db, actor, "hitl.approve", target="hitl:12", outcome="ok", detail={...})

Rows are hash-chained (sha256 over canonical JSON + previous hash). verify_chain()
recomputes the chain and reports the first broken row. Writes are serialised with a
lock so concurrent requests cannot fork the chain inside one process; for multi-worker
deployments put the chain head behind a DB-level lock (SELECT ... FOR UPDATE).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog

GENESIS = "0" * 64
_lock = asyncio.Lock()


def _canon(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), default=str)


def _digest(row: dict, prev: str) -> str:
    return hashlib.sha256((prev + _canon(row)).encode()).hexdigest()


def request_hash(payload) -> str:
    return hashlib.sha256(_canon(payload if isinstance(payload, dict) else {"v": str(payload)}).encode()).hexdigest()


async def audit(db: AsyncSession, actor: str, event: str, target: str | None = None,
                outcome: str = "ok", detail: dict | None = None, request: dict | None = None) -> AuditLog:
    async with _lock:
        last = (await db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))).scalar_one_or_none()
        prev = last.hash if last else GENESIS
        row = {"ts": datetime.now(timezone.utc).isoformat(), "actor": actor, "event": event, "target": target,
               "outcome": outcome, "detail": _canon(detail) if detail else None,
               "request_hash": request_hash(request) if request is not None else None}
        entry = AuditLog(**row, prev_hash=prev, hash=_digest(row, prev))
        db.add(entry)
        await db.commit()
        return entry


async def verify_chain(db: AsyncSession) -> dict:
    rows = (await db.execute(select(AuditLog).order_by(AuditLog.id))).scalars().all()
    prev = GENESIS
    for r in rows:
        body = {"ts": r.ts, "actor": r.actor, "event": r.event, "target": r.target, "outcome": r.outcome,
                "detail": r.detail, "request_hash": r.request_hash}
        if r.prev_hash != prev or r.hash != _digest(body, prev):
            return {"valid": False, "checked": r.id, "broken_at": r.id, "total": len(rows)}
        prev = r.hash
    return {"valid": True, "total": len(rows), "head": prev}
