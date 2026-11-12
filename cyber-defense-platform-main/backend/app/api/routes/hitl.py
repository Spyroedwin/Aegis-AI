from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.policy import PSEUDO_ACTIONS, PolicyError, validate_action
from app.db.database import get_db
from app.models.alert import Alert
from app.models.hitl import HITLAction
from app.models.response_record import ResponseRecord
from app.services.audit import audit
from app.services.decision_engine import feedback_loop
from app.services.response_executor import execute_response, rollback_record

router = APIRouter()
QUEUE_TTL = timedelta(minutes=30)


class HITLCreate(BaseModel):
    action: str
    target: str
    risk_score: float = Field(ge=0.0, le=1.0)
    triggered_by: str = Field(max_length=100)


class PseudoCreate(BaseModel):
    action: str
    target: str
    note: Optional[str] = Field(None, max_length=500)


class ApprovePayload(BaseModel):
    note: Optional[str] = None


class DenyPayload(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


async def _resolve_attack_type(triggered_by: str, db: AsyncSession) -> str:
    """triggered_by is 'alert_<id>' when created by the decision engine."""
    try:
        if triggered_by.startswith("alert_"):
            alert = (await db.execute(select(Alert).where(Alert.id == int(triggered_by.split("_", 1)[1])))).scalar_one_or_none()
            if alert and alert.type:
                return alert.type
    except Exception:  # noqa: BLE001
        pass
    return "unknown"


async def _expire_stale(db: AsyncSession):
    await db.execute(update(HITLAction).where(HITLAction.status == "pending",
                                              HITLAction.expires_at < datetime.utcnow()).values(status="expired"))
    await db.commit()


@router.get("/queue")
async def get_queue(db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin", "analyst"))):
    await _expire_stale(db)
    rows = (await db.execute(select(HITLAction).where(HITLAction.status == "pending")
                             .order_by(HITLAction.risk_score.desc()))).scalars().all()
    return {"data": rows}


@router.post("")
async def create_action(payload: HITLCreate, db: AsyncSession = Depends(get_db),
                        current_user=Depends(require_role("admin", "analyst"))):
    try:
        target = validate_action(payload.action, payload.target)
    except PolicyError as e:
        await audit(db, current_user.username, "hitl.create", payload.target, "denied", {"reason": str(e), "action": payload.action})
        raise HTTPException(status_code=422, detail=str(e))
    action = HITLAction(action=payload.action, target=target, risk_score=payload.risk_score,
                        triggered_by=payload.triggered_by, expires_at=datetime.utcnow() + QUEUE_TTL)
    db.add(action)
    await db.commit()
    await db.refresh(action)
    await audit(db, current_user.username, "hitl.create", f"hitl:{action.id}", "ok",
                {"action": action.action, "target": target}, request=payload.model_dump())
    return action


@router.post("/pseudo")
async def request_pseudo_attack(payload: PseudoCreate, db: AsyncSession = Depends(get_db),
                                current_user=Depends(require_role("admin", "analyst"))):
    """Queue a lab-only active-response module. NEVER executes directly - it lands in the HITL queue."""
    if payload.action not in PSEUDO_ACTIONS:
        raise HTTPException(status_code=422, detail=f"action must be one of {sorted(PSEUDO_ACTIONS)}")
    try:
        target = validate_action(payload.action, payload.target)
    except PolicyError as e:
        await audit(db, current_user.username, "pseudo.request", payload.target, "denied", {"reason": str(e), "action": payload.action})
        raise HTTPException(status_code=422, detail=str(e))
    action = HITLAction(action=payload.action, target=target, risk_score=0.5,
                        triggered_by=f"manual:{current_user.username}", expires_at=datetime.utcnow() + QUEUE_TTL)
    db.add(action)
    await db.commit()
    await db.refresh(action)
    await audit(db, current_user.username, "pseudo.request", f"hitl:{action.id}", "ok",
                {"action": payload.action, "target": target, "note": payload.note})
    return {"status": "pending", "action_id": action.id, "expires_at": action.expires_at}


@router.post("/{action_id}/approve")
async def approve_action(action_id: int, payload: ApprovePayload, db: AsyncSession = Depends(get_db),
                         current_user=Depends(require_role("admin", "analyst"))):
    action = (await db.execute(select(HITLAction).where(HITLAction.id == action_id))).scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    # Atomic claim: only one concurrent approver can move pending -> executing.
    claim = await db.execute(update(HITLAction).where(
        HITLAction.id == action_id, HITLAction.status == "pending", HITLAction.expires_at >= datetime.utcnow())
        .values(status="executing", approved_by=current_user.username))
    await db.commit()
    if claim.rowcount != 1:
        await db.refresh(action)
        detail = "Action has expired" if action.status in ("pending", "expired") else f"Action is {action.status}"
        if action.status == "pending":
            action.status = "expired"
            await db.commit()
        raise HTTPException(status_code=409, detail=detail)
    await db.refresh(action)

    attack_type = await _resolve_attack_type(action.triggered_by, db)
    res = await execute_response(action=action.action, target=action.target, risk_score=action.risk_score,
                                 attack_type=attack_type, approved_by=current_user.username,
                                 hitl_id=action_id, db=db)
    action.status = "done" if res["success"] else ("dry_run" if res["mode"] == "dry_run" else "failed")
    await db.commit()
    await audit(db, current_user.username, "hitl.approve", f"hitl:{action_id}",
                "ok" if res["success"] else res["mode"], {"note": payload.note, "action": action.action,
                                                          "target": action.target, "record_id": res.get("record_id")})
    await feedback_loop(action_id, True, attack_type, action.action, action.risk_score, action.context)
    return {"status": action.status, "action_id": action_id, "executed": res["success"], "verified": res["verified"],
            "mode": res["mode"], "message": res["message"], "record_id": res.get("record_id")}


@router.post("/{action_id}/deny")
async def deny_action(action_id: int, payload: DenyPayload, db: AsyncSession = Depends(get_db),
                      current_user=Depends(require_role("admin", "analyst"))):
    action = (await db.execute(select(HITLAction).where(HITLAction.id == action_id))).scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    claim = await db.execute(update(HITLAction).where(
        HITLAction.id == action_id, HITLAction.status == "pending", HITLAction.expires_at >= datetime.utcnow())
        .values(status="cancelled", denied_by=current_user.username, reason=payload.reason))
    await db.commit()
    if claim.rowcount != 1:
        raise HTTPException(status_code=409, detail="Action is no longer pending")
    await db.refresh(action)
    await audit(db, current_user.username, "hitl.deny", f"hitl:{action_id}", "ok",
                {"reason": payload.reason, "action": action.action, "target": action.target})
    await feedback_loop(action_id, False, await _resolve_attack_type(action.triggered_by, db),
                        action.action, action.risk_score, action.context)
    return {"status": "cancelled"}


@router.get("/{action_id}/result")
async def action_result(action_id: int, db: AsyncSession = Depends(get_db),
                        current_user=Depends(require_role("admin", "analyst"))):
    recs = (await db.execute(select(ResponseRecord).where(ResponseRecord.hitl_id == action_id)
                             .order_by(ResponseRecord.id.desc()))).scalars().all()
    if not recs:
        raise HTTPException(status_code=404, detail="No execution record for this action")
    return {"data": [{"id": r.id, "action": r.action, "target": r.target, "mode": r.mode, "success": r.success,
                      "verified": r.verified, "output": r.output, "executed_at": r.executed_at,
                      "expires_at": r.expires_at, "rolled_back_at": r.rolled_back_at} for r in recs]}


@router.delete("/{action_id}/unblock")
async def unblock_action(action_id: int, db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin"))):
    """Admin only - roll back an enforced action (verifies the rule is really gone)."""
    action = (await db.execute(select(HITLAction).where(HITLAction.id == action_id))).scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    recs = (await db.execute(select(ResponseRecord).where(
        ResponseRecord.hitl_id == action_id, ResponseRecord.mode == "enforced",
        ResponseRecord.rolled_back_at.is_(None)))).scalars().all()
    if not recs:
        raise HTTPException(status_code=400, detail="Nothing enforced for this action (or already rolled back)")
    results = [await rollback_record(db, r, current_user.username, "manual unblock") for r in recs]
    ok = all(r["success"] for r in results)
    if ok:
        action.status = "unblocked"
        await db.commit()
    return {"status": "unblocked" if ok else "failed", "target": action.target, "success": ok,
            "message": "; ".join(r["message"] for r in results)}
