import warnings
import logging
from fastapi.responses import JSONResponse
warnings.filterwarnings("ignore", category=RuntimeWarning)
logging.basicConfig(level=logging.INFO)

from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.core.config import settings
from app.api.routes import auth, alerts, incidents, hitl, rules, model, cve, signatures, audit, attribution, evidence, honeypot, sandbox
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

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.middleware("http")(__import__("app.core.metrics", fromlist=["x"]).http_middleware)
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
app.include_router(honeypot.router,          prefix="/v1/honeypot",     tags=["Honeypot"])
app.include_router(sandbox.router,           prefix="/v1/sandbox",      tags=["Sandbox"])
app.include_router(audit.router,             prefix="/v1/audit",        tags=["Audit"])
app.include_router(attribution.router,       prefix="/v1/attribution",  tags=["Attribution"])
app.include_router(evidence.router,          prefix="/v1/incidents",    tags=["Evidence"])
app.include_router(rules.router,             prefix="/v1/rules",        tags=["Rules"])
app.include_router(model.router,             prefix="/v1/model",        tags=["Model"])
app.include_router(cve.router,               prefix="/v1/cves",         tags=["CVEs"])
app.include_router(signatures.router,        prefix="/v1/signatures",   tags=["Signatures"])
app.include_router(threat_intel_router,      prefix="/v1",              tags=["Threat Intel"])
app.include_router(admin.router,             prefix="/v1/admin",        tags=["Admin"])
app.include_router(chain_router,             prefix="/v1",              tags=["Incidents"])
app.include_router(ai_router,               prefix="/v1",              tags=["AI"])
app.include_router(ai_chat.router,           prefix="/v1/ai",           tags=["AI Chat"])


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
    async def _engine_report():
        from app.services.sig_deploy import engine_status
        try:
            st = await asyncio.to_thread(engine_status)
            bad = [c for c in st["checks"] if not c["ok"]]
            if bad:
                log.warning("Suricata deploy is NOT ready: %s", "; ".join(f"{c['name']} ({c.get('fix') or c.get('detail')})" for c in bad))
            else:
                log.info("Suricata deploy path OK (%s)", st.get("engine_counts"))
        except Exception:
            log.exception("engine status check failed")
    asyncio.create_task(_engine_report())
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


async def _maintenance_loop():
    """Every minute: roll back expired firewall actions, evaluate signature canaries."""
    import asyncio
    log = logging.getLogger("aegis.maintenance")
    from app.services.response_executor import expire_responses
    from app.services.sig_deploy import evaluate_canaries
    while True:
        await asyncio.sleep(60)
        try:
            async with AsyncSessionLocal() as db:
                n = await expire_responses(db)
                events = await evaluate_canaries(db)
                if n or events:
                    log.info("maintenance: %d responses rolled back, canary events %s", n, events)
        except Exception:
            log.exception("maintenance pass failed")


@app.on_event("startup")
async def start_maintenance():
    import asyncio, os
    if os.getenv("AEGIS_MAINTENANCE", "true").lower() == "true":
        asyncio.create_task(_maintenance_loop())


@app.get("/health")
async def health():
    """Liveness: the process is up. Cheap, no dependencies."""
    return {"status": "ok"}


@app.get("/health/ready")
async def health_ready():
    """Readiness: real checks of every dependency. 'degraded' = running with reduced capability."""
    import asyncio, os, shutil, time
    from pathlib import Path
    from sqlalchemy import text
    from app.ml.predictor import models_status
    from app.services import sig_rules as R
    comps = {}
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
        comps["database"] = {"status": "ok"}
    except Exception as e:
        comps["database"] = {"status": "down", "error": str(e)[:120]}
    st = models_status()
    comps["ml_models"] = {"status": "ok" if st["models_loaded"] else "degraded", "error": st["error"],
                          "version": st["metrics"].get("model_version")}
    eve = os.getenv("EVE_LOG", "")
    if eve and Path(eve).exists():
        age = time.time() - Path(eve).stat().st_mtime
        comps["suricata_eve"] = {"status": "ok" if age < 600 else "degraded", "seconds_since_write": int(age)}
    else:
        comps["suricata_eve"] = {"status": "not_configured" if not eve else "down", "path": eve or None}
    comps["suricata_binary"] = {"status": "ok" if R.suricata_available() else "degraded"}
    comps["suricatasc"] = {"status": "ok" if R.engine_which(settings.SURICATASC_BIN) else "degraded"}
    comps["honeypot_ingest"] = {"status": "ok" if settings.HONEYPOT_TOKEN else "not_configured"}
    comps["sandbox"] = {"status": "ok" if settings.CUCKOO_URL else "not_configured"}
    comps["pcap_ring"] = {"status": "ok" if settings.PCAP_RING_DIR and Path(settings.PCAP_RING_DIR).is_dir() else "not_configured"}
    try:
        import httpx
        async with httpx.AsyncClient(timeout=2) as c:
            r = await c.get(settings.OLLAMA_URL.rstrip("/") + "/api/tags")
        comps["ollama"] = {"status": "ok" if r.status_code == 200 else "degraded"}
    except Exception:
        comps["ollama"] = {"status": "degraded"}
    du = shutil.disk_usage(".")
    comps["disk"] = {"status": "ok" if du.free / du.total > 0.05 else "degraded", "free_pct": round(100 * du.free / du.total, 1)}
    overall = "down" if comps["database"]["status"] == "down" else (
        "degraded" if any(c["status"] in ("degraded", "down") for c in comps.values()) else "ok")
    return JSONResponse({"status": overall, "components": comps}, status_code=503 if overall == "down" else 200)


@app.get("/metrics", include_in_schema=False)
async def metrics(request: Request):
    """Prometheus scrape endpoint. Set METRICS_TOKEN to require 'Authorization: Bearer <token>'."""
    import hmac
    from app.core import metrics as M
    if settings.METRICS_TOKEN:
        sent = request.headers.get("authorization", "")
        if not hmac.compare_digest(sent, f"Bearer {settings.METRICS_TOKEN}"):
            return Response(status_code=401)
    async with AsyncSessionLocal() as db:
        await M.refresh(db)
    body, ctype = M.render()
    return Response(content=body, media_type=ctype)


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
