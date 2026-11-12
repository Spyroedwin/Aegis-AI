from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from typing import Literal
from app.services.audit import audit
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional
from app.db.database import get_db
from app.models.alert import Alert
from app.schemas.alert import AlertCreate, AlertResponse, AlertListResponse
from app.api.deps import get_current_user, require_role
from app.services.websocket_manager import manager
from app.services.decision_engine import process_alert
import logging
import math

router = APIRouter()


@router.get("", response_model=AlertListResponse)
async def get_alerts(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=200),
    severity: Optional[str] = None,
    type: Optional[str] = None,
    from_: Optional[str] = Query(None, alias="from", description="ISO 8601 UTC start"),
    to: Optional[str] = Query(None, description="ISO 8601 UTC end"),
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    query = select(Alert)
    count_query = select(func.count(Alert.id))

    if severity:
        query = query.where(Alert.severity == severity)
        count_query = count_query.where(Alert.severity == severity)
    if type:
        query = query.where(Alert.type == type)
        count_query = count_query.where(Alert.type == type)
    if from_:
        query = query.where(Alert.timestamp >= from_)
        count_query = count_query.where(Alert.timestamp >= from_)
    if to:
        query = query.where(Alert.timestamp <= to)
        count_query = count_query.where(Alert.timestamp <= to)

    total = (await db.execute(count_query)).scalar()
    query = query.order_by(Alert.timestamp.desc()).offset((page - 1) * limit).limit(limit)
    alerts = (await db.execute(query)).scalars().all()

    return {
        "data": alerts,
        "total": total,
        "page": page,
        "pages": math.ceil(total / limit) if total else 1,
    }


@router.post("", response_model=AlertResponse)
async def create_alert(
    payload: AlertCreate,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(require_role("admin", "analyst")),  # sensors/analysts only; viewers must not inject alerts
):
    data = payload.model_dump()
    event_time = data.pop("event_time", None)
    alert = Alert(**data)
    if event_time:
        alert.timestamp = event_time
    db.add(alert)
    await db.commit()
    await db.refresh(alert)

    # Broadcast to WebSocket first so the live feed never waits on ML/firewall work
    await manager.broadcast({
        "id": alert.id,
        "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
        "severity": alert.severity,
        "type": alert.type,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "confidence": alert.confidence,
        "mitre_tactic": alert.mitre_tactic,
    })

    try:
        await process_alert(alert, db)
    except Exception:  # noqa: BLE001 - a decision-engine failure must not lose the stored alert
        logging.getLogger("aegis.alerts").exception("process_alert failed for alert %s", alert.id)
    return alert


class DispositionPayload(BaseModel):
    disposition: Literal["true_positive", "false_positive"]


@router.patch("/{alert_id}/disposition")
async def set_disposition(alert_id: int, payload: DispositionPayload, db: AsyncSession = Depends(get_db),
                          current_user=Depends(require_role("admin", "analyst"))):
    """Analyst verdict on an alert. Feeds canary-rule monitoring and verified-label training."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.disposition = payload.disposition
    alert.disposition_by = current_user.username
    await db.commit()
    await audit(db, current_user.username, "alert.disposition", f"alert:{alert_id}", "ok",
                {"disposition": payload.disposition, "signature_id": alert.signature_id, "type": alert.type})
    return {"id": alert_id, "disposition": alert.disposition}
