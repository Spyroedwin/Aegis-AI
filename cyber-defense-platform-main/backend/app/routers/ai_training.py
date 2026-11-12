"""
POST /ai/training/toggle
Admin-only.  Starts or pauses the ML retraining pipeline.

The training state is persisted in a tiny JSON sidecar file
(app/state/training_state.json) so it survives process restarts
without needing a new DB table.

When active=True  → a background task kicks off retrain()
When active=False → a shared cancel-event is set; retrain() checks it
                    between epochs and exits cleanly.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel

from app.api.deps import require_role  

router = APIRouter()

# ── state file ──────────────────────────────────────────────────────────────
STATE_DIR = Path(__file__).parent.parent / "state"
STATE_DIR.mkdir(parents=True, exist_ok=True)
STATE_FILE = STATE_DIR / "training_state.json"

_DEFAULT_STATE: dict[str, Any] = {
    "active": False,
    "last_retrain": None,
    "next_retrain": None,
    "model_version": "1.0.0",
}

# asyncio Event used to signal the background task to stop
_cancel_event: asyncio.Event = asyncio.Event()


def _load_state() -> dict[str, Any]:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return dict(_DEFAULT_STATE)


def _save_state(state: dict[str, Any]) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ── request / response schemas ───────────────────────────────────────────────
class TrainingToggleRequest(BaseModel):
    active: bool


class TrainingToggleResponse(BaseModel):
    active: bool
    last_retrain: str | None
    next_retrain: str | None
    mode: str = "real"


# ── background retraining task ───────────────────────────────────────────────
async def _fetch_labelled_alerts() -> list[dict]:
    """ONLY analyst-verified samples: alerts a human approved a response for, or marked
    true_positive / false_positive. Raw sensor labels are excluded - training on them would make
    the model learn its own detectors (circular labels)."""
    from sqlalchemy import select
    from app.db.database import AsyncSessionLocal
    from app.models.alert import Alert
    from app.models.hitl import HITLAction
    async with AsyncSessionLocal() as db:
        approved = set()
        for trig in (await db.execute(select(HITLAction.triggered_by).where(HITLAction.status.in_(["done", "dry_run", "failed"])))).scalars():
            if trig and trig.startswith("alert_"):
                try:
                    approved.add(int(trig.split("_", 1)[1]))
                except ValueError:
                    pass
        rows = (await db.execute(select(Alert))).scalars().all()
    out = []
    for a in rows:
        if a.disposition == "false_positive":
            label = "normal"
        elif a.disposition == "true_positive" or a.id in approved:
            label = a.type
        else:
            continue
        out.append({"src_port": a.src_port or 0, "dst_port": a.dst_port or 0, "confidence": a.confidence or 0.0,
                    "severity": a.severity, "mitre_tactic": a.mitre_tactic, "label": label, "group": a.src_ip})
    return out


async def _run_retrain() -> None:
    """Real retrain: Isolation Forest + XGBoost on bootstrap data plus labelled DB alerts,
    run in a worker thread, then hot-reloaded. Cancellation is honoured between stages
    (a model fit that has already started runs to completion)."""
    from app.ml.predictor import reload_models
    from app.ml.train_models import train_and_save

    state = _load_state()
    state["active"] = True
    _save_state(state)
    metrics = None
    try:
        alerts = await _fetch_labelled_alerts()
        if not _cancel_event.is_set():
            metrics = await asyncio.to_thread(train_and_save, alerts, _cancel_event.is_set)
            await asyncio.to_thread(reload_models)
    except InterruptedError:
        logging.getLogger("aegis.train").info("retrain cancelled")
    except Exception:  # noqa: BLE001
        logging.getLogger("aegis.train").exception("retrain failed")
    finally:
        state = _load_state()
        if metrics:
            state["last_retrain"] = datetime.now(timezone.utc).isoformat()
            state["model_version"] = metrics["model_version"]
        state["active"] = False
        _save_state(state)


# ── endpoint ─────────────────────────────────────────────────────────────────
@router.post("/ai/training/toggle", response_model=TrainingToggleResponse)
async def toggle_training(
    body: TrainingToggleRequest,
    background_tasks: BackgroundTasks,
    _user=Depends(require_role("admin")),
):
    state = _load_state()

    if body.active and not state.get("active"):
        # Start training
        _cancel_event.clear()
        background_tasks.add_task(_run_retrain)
        state["active"] = True
        _save_state(state)

    elif not body.active and state.get("active"):
        # Stop training
        _cancel_event.set()
        state["active"] = False
        _save_state(state)

    # Re-read to get the freshest last_retrain / next_retrain
    state = _load_state()
    return TrainingToggleResponse(
        active=state.get("active", False),
        last_retrain=state.get("last_retrain"),
        next_retrain=state.get("next_retrain"),
        mode="real",
    )


# ── read-only helper used by GET /model/stats ─────────────────────────────────
def get_training_state() -> dict[str, Any]:
    """Import this in your model-stats router to add training fields."""
    return _load_state()
