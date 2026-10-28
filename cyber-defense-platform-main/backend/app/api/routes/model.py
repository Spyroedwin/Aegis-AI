from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from datetime import date

from app.api.deps import get_current_user
from app.db.database import get_db
from app.ml.predictor import models_loaded, encoders
from app.models.alert import Alert
from app.models.incident import Incident
from app.routers.ai_training import get_training_state

router = APIRouter()


class PredictRequest(BaseModel):
    src_port: Optional[int] = 0
    dst_port: Optional[int] = 0
    confidence: float = 0.5
    severity: str = "medium"
    mitre_tactic: Optional[str] = "none"


@router.get("/stats")
async def model_stats(
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    # ── live training state from the JSON sidecar ────────────────────────
    t = get_training_state()

    # ── real-time counts from the DB ─────────────────────────────────────
    today_start = date.today().isoformat()
    alerts_today_result = await db.execute(
        select(func.count(Alert.id)).where(
            Alert.timestamp >= today_start
        )
    )
    alerts_today = alerts_today_result.scalar() or 0

    incidents_open_result = await db.execute(
        select(func.count(Incident.id)).where(
            Incident.status.in_(["open", "investigating"])
        )
    )
    incidents_open = incidents_open_result.scalar() or 0

    classes = encoders.get("classes", []) if models_loaded else []

    # ── static demo metrics (pre-trained model baseline) ─────────────────
    # These are the metrics from the initial training run on NSL-KDD.
    # They are NOT updated dynamically — real retraining integration is a
    # future task. The 'mode' field makes this transparent to tooling.
    _STATIC_ACCURACY = 0.874
    _STATIC_FPR      = 0.062
    _STATIC_FNR      = 0.041

    # Allow overriding via state file if a real retrain ever writes metrics there
    accuracy            = t.get("accuracy",            _STATIC_ACCURACY)
    false_positive_rate = t.get("false_positive_rate", _STATIC_FPR)
    false_negative_rate = t.get("false_negative_rate", _STATIC_FNR)

    return {
        # contract fields
        "accuracy":             accuracy,
        "false_positive_rate":  false_positive_rate,
        "false_negative_rate":  false_negative_rate,
        "model_version":        t.get("model_version", "v1.0"),
        "last_retrain":         t.get("last_retrain"),
        "training_active":      t.get("active", False),
        "alerts_today":         alerts_today,
        "incidents_open":       incidents_open,
        # extras (non-breaking)
        "models_loaded":        models_loaded,
        "attack_types":         classes,
        "metrics_source":       "static_demo",  # honest label — not computed live
    }


@router.post("/predict")
async def predict(
    payload: PredictRequest,
    current_user=Depends(get_current_user),
):
    from app.ml.predictor import predict_alert
    return predict_alert(
        payload.src_port,
        payload.dst_port,
        payload.confidence,
        payload.severity,
        payload.mitre_tactic,
    )
