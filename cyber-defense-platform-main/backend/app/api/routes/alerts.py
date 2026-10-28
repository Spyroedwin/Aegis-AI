from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional
from app.db.database import get_db
from app.models.alert import Alert
from app.schemas.alert import AlertCreate, AlertResponse, AlertListResponse
from app.api.deps import get_current_user
from app.services.websocket_manager import manager
from app.services.decision_engine import process_alert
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
    current_user=Depends(get_current_user),
):
    alert = Alert(**payload.model_dump())
    db.add(alert)
    await db.commit()
    await db.refresh(alert)

    # Run through decision engine
    await process_alert(alert, db)

    # Broadcast to WebSocket
    await manager.broadcast({
        "id": alert.id,
        "timestamp": str(alert.timestamp),
        "severity": alert.severity,
        "type": alert.type,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "confidence": alert.confidence,
        "mitre_tactic": alert.mitre_tactic,
    })
    return alert
