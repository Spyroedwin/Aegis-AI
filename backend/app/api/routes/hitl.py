from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timedelta
from app.db.database import get_db
from app.models.hitl import HITLAction
from app.models.alert import Alert
from app.api.deps import get_current_user, require_role
from app.services.decision_engine import feedback_loop
from app.services.response_executor import execute_response
from pydantic import BaseModel
from typing import Optional

router = APIRouter()

class HITLCreate(BaseModel):
    action: str
    target: str
    risk_score: float
    triggered_by: str

class ApprovePayload(BaseModel):
    note: Optional[str] = None

class DenyPayload(BaseModel):
    reason: str


# ── Helper: resolve real attack_type from triggered_by ────────────────────────
async def _resolve_attack_type(triggered_by: str, db: AsyncSession) -> str:
    """
    triggered_by is stored as 'alert_<id>' by decision_engine.py.
    Extract the alert id, fetch the Alert row, return its type.
    Falls back to 'unknown' safely if anything fails.
    """
    try:
        # Expect format like "alert_42"
        if triggered_by.startswith("alert_"):
            alert_id = int(triggered_by.split("_", 1)[1])
            result = await db.execute(select(Alert).where(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            if alert and alert.type:
                return alert.type
    except (ValueError, IndexError, Exception):
        pass
    return "unknown"


@router.get("/queue")
async def get_queue(
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin", "analyst"))
):
    now = datetime.utcnow()
    result = await db.execute(select(HITLAction).where(HITLAction.status == "pending"))
    actions = result.scalars().all()

    # FIX 5: Auto-expire items past their expires_at before returning the queue.
    live_actions = []
    for action in actions:
        if action.expires_at and action.expires_at < now:
            action.status = "expired"
        else:
            live_actions.append(action)

    if len(live_actions) < len(actions):
        await db.commit()

    return {"data": live_actions}


@router.post("")
async def create_action(
    payload: HITLCreate,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin", "analyst"))
):
    action = HITLAction(
        **payload.model_dump(),
        expires_at=datetime.utcnow() + timedelta(minutes=30)
    )
    db.add(action)
    await db.commit()
    await db.refresh(action)
    return action


@router.post("/{action_id}/approve")
async def approve_action(
    action_id: int,
    payload: ApprovePayload,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin", "analyst"))
):
    result = await db.execute(select(HITLAction).where(HITLAction.id == action_id))
    action = result.scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    if action.status != "pending":
        raise HTTPException(status_code=400, detail="Action is not pending")

    # FIX 5: Block approval of expired items
    if action.expires_at and action.expires_at < datetime.utcnow():
        action.status = "expired"
        await db.commit()
        raise HTTPException(status_code=400, detail="Action has expired and cannot be approved")

    action.status      = "executing"
    action.approved_by = current_user.username
    await db.commit()

    exec_result = await execute_response(
        action=action.action,
        target=action.target,
        risk_score=action.risk_score,
        attack_type=(await _resolve_attack_type(action.triggered_by, db)),
        approved_by=current_user.username,
        hitl_id=action_id,
    )

    action.status = "done" if exec_result["success"] else "failed"
    await db.commit()

    # FIX 1: Use real attack_type from the triggering Alert row
    real_attack_type = await _resolve_attack_type(action.triggered_by, db)
    await feedback_loop(action_id, True, real_attack_type, action.action, action.risk_score, action.context)

    return {
        "status":    action.status,
        "action_id": action_id,
        "executed":  exec_result["success"],
        "message":   exec_result["message"],
    }


@router.post("/{action_id}/deny")
async def deny_action(
    action_id: int,
    payload: DenyPayload,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin", "analyst"))
):
    result = await db.execute(select(HITLAction).where(HITLAction.id == action_id))
    action = result.scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    if action.status != "pending":
        raise HTTPException(status_code=400, detail="Action is not pending")

    # FIX 5: Block denial of expired items
    if action.expires_at and action.expires_at < datetime.utcnow():
        action.status = "expired"
        await db.commit()
        raise HTTPException(status_code=400, detail="Action has expired and cannot be denied")

    action.status    = "cancelled"
    action.denied_by = current_user.username
    action.reason    = payload.reason
    await db.commit()

    # FIX 1: Use real attack_type from the triggering Alert row
    real_attack_type = await _resolve_attack_type(action.triggered_by, db)
    await feedback_loop(action_id, False, real_attack_type, action.action, action.risk_score, action.context)

    return {"status": "cancelled"}


@router.delete("/{action_id}/unblock")
async def unblock_action(
    action_id: int,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin"))
):
    """Admin only — remove a firewall block that was previously applied."""
    from app.services.response_executor import unblock_ip_firewall

    result = await db.execute(select(HITLAction).where(HITLAction.id == action_id))
    action = result.scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    if action.status != "done":
        raise HTTPException(status_code=400, detail="Action was not executed — nothing to unblock")

    fw = unblock_ip_firewall(action.target)
    action.status = "unblocked"
    await db.commit()

    return {
        "status":  "unblocked",
        "target":  action.target,
        "success": fw["success"],
        "message": fw["message"],
    }
