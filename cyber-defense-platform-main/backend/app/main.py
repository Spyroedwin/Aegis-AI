import warnings
import logging
import os
import asyncio
warnings.filterwarnings("ignore", category=RuntimeWarning)
logging.basicConfig(level=logging.INFO)

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.core.config import settings
from app.api.routes import auth, alerts, incidents, hitl, rules, model, cve, signatures
from app.api.routes import admin
from app.routers.incidents_chain import router as chain_router
from app.routers.ai_training import router as ai_router
from app.routers.threat_intel import router as threat_intel_router   # ← real router
from app.api.routes import ai_chat
from app.db.database import AsyncSessionLocal
from app.models.master_config import MasterConfig
from app.services.websocket_manager import manager
from app.core.security import decode_token
from trivy_scan import scan_and_save
# from app.api.routes import attribution

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── WebSocket at contract path /v1/ws/alerts ──────────────────────────────
@app.websocket("/v1/ws/alerts")
async def websocket_alerts(websocket: WebSocket, token: str = Query(...)):
    payload = decode_token(token)
    if not payload:
        await websocket.close(code=1008)
        return
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

app.include_router(auth.router,              prefix="/v1/auth",         tags=["Auth"])
app.include_router(alerts.router,            prefix="/v1/alerts",       tags=["Alerts"])
app.include_router(incidents.router,         prefix="/v1/incidents",    tags=["Incidents"])
app.include_router(hitl.router,              prefix="/v1/hitl",         tags=["HITL"])
app.include_router(rules.router,             prefix="/v1/rules",        tags=["Rules"])
app.include_router(model.router,             prefix="/v1/model",        tags=["Model"])
app.include_router(cve.router,               prefix="/v1/cves",         tags=["CVEs"])
app.include_router(signatures.router,        prefix="/v1/signatures",   tags=["Signatures"])
app.include_router(threat_intel_router,      prefix="/v1",              tags=["Threat Intel"])
app.include_router(admin.router,             prefix="/v1/admin",        tags=["Admin"])
app.include_router(chain_router,             prefix="/v1",              tags=["Incidents"])
app.include_router(ai_router,               prefix="/v1",              tags=["AI"])
app.include_router(ai_chat.router,           prefix="/v1/ai",           tags=["AI Chat"])
# app.include_router(attribution.router, prefix="/v1/attribution", tags=["Attribution"])


@app.on_event("startup")
async def load_master_password_hash():
    """
    On startup, check if the master password hash has been overridden in the DB.
    If so, load it into settings so the in-.env plain password is never used again
    after the first custom change.
    """
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(MasterConfig).where(MasterConfig.key == "master_password_hash")
            )
            config = result.scalar_one_or_none()
            if config:
                settings.MASTER_PASSWORD_HASH = config.value
                logging.getLogger(__name__).info(
                    "Master password hash loaded from DB"
                )
    except Exception as e:
        logging.getLogger(__name__).warning(
            "Could not load master password hash from DB (table may not exist yet): %s", e
        )


@app.on_event("startup")
async def schedule_cve_scans():
    """
    Populates the cves table on boot, then re-scans periodically so
    GET /v1/cves has real data (plan calls for Trivy results "cached 6hr").
    Runs as a background task so a slow/missing Trivy install never blocks
    API startup; failures are logged and retried next cycle.
    """
    interval_hours = float(os.getenv("AEGIS_CVE_SCAN_INTERVAL_HOURS", "6"))

    async def loop():
        while True:
            try:
                await scan_and_save()
            except Exception as e:
                logging.getLogger(__name__).warning("CVE scan failed: %s", e)
            await asyncio.sleep(interval_hours * 3600)

    asyncio.create_task(loop())


@app.get("/")
async def root():
    return {"status": "CyberDefense API running"}
