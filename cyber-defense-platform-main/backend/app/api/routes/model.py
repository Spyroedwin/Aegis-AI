from datetime import datetime, time, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.db.database import get_db
from app.ml.predictor import models_status, predict_alert
from app.ml.rl_agent import rl_agent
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
async def model_stats(db: AsyncSession = Depends(get_db), current_user=Depends(get_current_user)):
    t = get_training_state()
    st = models_status()
    m = st["metrics"]

    midnight = datetime.combine(datetime.now(timezone.utc).date(), time.min, tzinfo=timezone.utc)
    alerts_today = (await db.execute(
        select(func.count(Alert.id)).where(Alert.timestamp >= midnight))).scalar() or 0
    incidents_open = (await db.execute(
        select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"])))).scalar() or 0

    loaded = st["models_loaded"]
    return {
        # contract fields - all computed from the stored holdout metrics, not hard-coded
        "accuracy": m.get("accuracy", 0.0) if loaded else 0.0,
        "false_positive_rate": m.get("false_positive_rate", 0.0) if loaded else 0.0,
        "false_negative_rate": m.get("false_negative_rate", 0.0) if loaded else 0.0,
        "model_version": m.get("model_version", t.get("model_version", "unloaded")),
        "last_retrain": t.get("last_retrain") or m.get("trained_at"),
        "training_active": t.get("active", False),
        "alerts_today": alerts_today,
        "incidents_open": incidents_open,
        # extras (non-breaking)
        "models_loaded": loaded,
        "attack_types": st["classes"] if loaded else [],
        "metrics_source": m.get("data_source", "none"),
        "metrics_note": m.get("metrics_note"),
        "isolation_forest": m.get("isolation_forest"),
        "macro_f1": m.get("macro_f1") if loaded else None,
        "per_class": m.get("per_class") if loaded else None,
        "calibration_ece": m.get("calibration_ece") if loaded else None,
        "data_provenance": m.get("data_provenance"),
        "model_error": st["error"],
        "rl_agent": rl_agent.stats(),
    }


@router.post("/predict")
async def predict(payload: PredictRequest, current_user=Depends(get_current_user)):
    return predict_alert(payload.src_port, payload.dst_port, payload.confidence,
                         payload.severity, payload.mitre_tactic)
