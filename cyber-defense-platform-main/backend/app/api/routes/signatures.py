from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import Optional
from app.db.database import get_db
from app.models.signature import Signature
from app.api.deps import get_current_user, require_role

router = APIRouter()


class RejectPayload(BaseModel):
    reason: Optional[str] = None


@router.get("")
async def get_signatures(
    status: Optional[str] = Query(None, description="pending | approved | rejected | active"),
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    query = select(Signature)
    if status:
        query = query.where(Signature.status == status)
    result = await db.execute(query)
    sigs = result.scalars().all()
    return {"data": sigs}


@router.post("/{sig_id}/approve")
async def approve_signature(
    sig_id: int,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(require_role("admin")),
):
    result = await db.execute(select(Signature).where(Signature.id == sig_id))
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(status_code=404, detail="Signature not found")
    sig.status = "active"
    await db.commit()
    return {"status": "active"}


@router.post("/{sig_id}/reject")
async def reject_signature(
    sig_id: int,
    payload: RejectPayload,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(require_role("admin")),
):
    result = await db.execute(select(Signature).where(Signature.id == sig_id))
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(status_code=404, detail="Signature not found")
    sig.status = "rejected"
    await db.commit()
    return {"status": "rejected"}
