import warnings
import logging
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
from app.db.database import AsyncSessionLocal, engine, Base
from app.db.migrate import ensure_schema
from app.models.master_config import MasterConfig
from app.services.websocket_manager import manager
from app.core.security import decode_token
# from app.api.routes import attribution

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()],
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
async def bootstrap():
    """Schema, ML models and (optionally) the first CVE scan. Each step is isolated so
    one failure never stops the API from serving."""
    import asyncio
    from app.ml.predictor import ensure_models
    log = logging.getLogger("aegis.startup")
    try:
        # importing the models registers them on Base.metadata before create_all
        import app.models  # noqa: F401
        await ensure_schema(engine, Base)
    except Exception:
        log.exception("schema bootstrap failed")
    ok = await asyncio.to_thread(ensure_models)
    log.info("ML models ready: %s", ok)
    if settings.CVE_AUTOSCAN:
        async def _first_scan():
            from app.services.cve_scanner import run_scan
            try:
                async with AsyncSessionLocal() as db:
                    await run_scan(db)
            except Exception:
                log.exception("initial CVE scan failed")
        asyncio.create_task(_first_scan())


@app.get("/health")
async def health():
    from app.ml.predictor import models_status
    st = models_status()
    return {"status": "ok", "models_loaded": st["models_loaded"], "model_error": st["error"]}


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


@app.get("/")
async def root():
    return {"status": "CyberDefense API running"}
