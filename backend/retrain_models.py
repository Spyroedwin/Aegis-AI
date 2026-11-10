"""Retrain Isolation Forest + XGBoost from the command line.

    cd backend && source venv/bin/activate && export PYTHONPATH=$PWD
    python retrain_models.py

Same code path as POST /v1/ai/training/toggle (bootstrap data + labelled DB alerts).
"""
import asyncio
import json

from app.ml.train_models import train_and_save
from app.routers.ai_training import _fetch_labelled_alerts

alerts = asyncio.run(_fetch_labelled_alerts())
print(json.dumps(train_and_save(alerts), indent=2))
