from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.db.database import get_db
from app.models.audit import AuditLog
from app.services.audit import verify_chain

router = APIRouter()


@router.get("")
async def list_audit(event: Optional[str] = None, actor: Optional[str] = None,
                     page: int = Query(1, ge=1), limit: int = Query(50, ge=1, le=200),
                     db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin"))):
    q = select(AuditLog)
    if event:
        q = q.where(AuditLog.event.like(f"{event}%"))
    if actor:
        q = q.where(AuditLog.actor == actor)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
    rows = (await db.execute(q.order_by(AuditLog.id.desc()).offset((page - 1) * limit).limit(limit))).scalars().all()
    data = [{"id": r.id, "ts": r.ts, "actor": r.actor, "event": r.event, "target": r.target, "outcome": r.outcome,
             "detail": r.detail, "hash": r.hash} for r in rows]
    return {"data": data, "total": total, "page": page, "pages": max(1, -(-total // limit))}


@router.get("/verify")
async def verify(db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin"))):
    return await verify_chain(db)
