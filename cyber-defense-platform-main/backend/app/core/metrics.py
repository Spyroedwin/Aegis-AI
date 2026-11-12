"""Prometheus metrics. HTTP metrics via middleware; domain gauges are computed from the database
at scrape time so they can never drift from reality."""
import time
from datetime import datetime, timezone

from prometheus_client import CollectorRegistry, Gauge, Histogram, Counter, generate_latest, CONTENT_TYPE_LATEST
from sqlalchemy import func, select

registry = CollectorRegistry()
HTTP_REQS = Counter("aegis_http_requests_total", "HTTP requests", ["method", "route", "status"], registry=registry)
HTTP_LAT = Histogram("aegis_http_request_seconds", "HTTP latency", ["route"], registry=registry,
                     buckets=(.01, .05, .1, .25, .5, 1, 2.5, 5, 10))
ALERTS = Gauge("aegis_alerts", "Stored alerts", ["type", "severity"], registry=registry)
ALERTS_24H = Gauge("aegis_alerts_last_24h", "Alerts in the last 24h", registry=registry)
LAST_ALERT_AGE = Gauge("aegis_last_alert_age_seconds", "Seconds since the newest alert", registry=registry)
HITL_PENDING = Gauge("aegis_hitl_pending", "Pending HITL actions", registry=registry)
INCIDENTS_OPEN = Gauge("aegis_incidents_open", "Open incidents", registry=registry)
SIGS = Gauge("aegis_signatures", "Signatures by status", ["status"], registry=registry)
RESP = Gauge("aegis_responses", "Response records by mode", ["mode", "action"], registry=registry)
RESP_ACTIVE = Gauge("aegis_responses_active_enforced", "Enforced actions not yet rolled back", registry=registry)
MODEL_LOADED = Gauge("aegis_model_loaded", "1 if ML models are loaded", registry=registry)
MODEL_ACC = Gauge("aegis_model_accuracy", "Holdout accuracy of the loaded model", registry=registry)
MODEL_FPR = Gauge("aegis_model_false_positive_rate", "Holdout FPR", registry=registry)
MODEL_FNR = Gauge("aegis_model_false_negative_rate", "Holdout FNR", registry=registry)
RL_DENIAL = Gauge("aegis_rl_denial_rate", "Analyst denial rate over last <=100 verdicts", registry=registry)
RL_FEEDBACK = Gauge("aegis_rl_feedback_total", "Analyst verdicts consumed by the RL agent", registry=registry)
CVES = Gauge("aegis_cves", "Open CVEs by severity", ["severity"], registry=registry)


async def http_middleware(request, call_next):
    start = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")        # template, not the raw path: bounded cardinality
        HTTP_REQS.labels(request.method, path, str(status)).inc()
        HTTP_LAT.labels(path).observe(time.perf_counter() - start)


async def refresh(db) -> None:
    from app.ml.predictor import models_status
    from app.ml.rl_agent import rl_agent
    from app.models.alert import Alert
    from app.models.cve import CVE
    from app.models.hitl import HITLAction
    from app.models.incident import Incident
    from app.models.response_record import ResponseRecord
    from app.models.signature import Signature

    ALERTS.clear(); SIGS.clear(); RESP.clear(); CVES.clear()
    for t, sev, n in (await db.execute(select(Alert.type, Alert.severity, func.count()).group_by(Alert.type, Alert.severity))).all():
        ALERTS.labels(t or "unknown", sev or "unknown").set(n)
    now = datetime.utcnow()
    last = (await db.execute(select(func.max(Alert.timestamp)))).scalar()
    if last:
        last = last.replace(tzinfo=None)
        LAST_ALERT_AGE.set((now - last).total_seconds())
    from datetime import timedelta
    ALERTS_24H.set((await db.execute(select(func.count(Alert.id)).where(Alert.timestamp >= now - timedelta(hours=24)))).scalar() or 0)
    HITL_PENDING.set((await db.execute(select(func.count(HITLAction.id)).where(HITLAction.status == "pending"))).scalar() or 0)
    INCIDENTS_OPEN.set((await db.execute(select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"])))).scalar() or 0)
    for st, n in (await db.execute(select(Signature.status, func.count()).group_by(Signature.status))).all():
        SIGS.labels(st or "unknown").set(n)
    for mode, act, n in (await db.execute(select(ResponseRecord.mode, ResponseRecord.action, func.count()).group_by(ResponseRecord.mode, ResponseRecord.action))).all():
        RESP.labels(mode, act).set(n)
    RESP_ACTIVE.set((await db.execute(select(func.count(ResponseRecord.id)).where(
        ResponseRecord.mode == "enforced", ResponseRecord.rolled_back_at.is_(None),
        ResponseRecord.expires_at.is_not(None)))).scalar() or 0)
    for sev, n in (await db.execute(select(CVE.severity, func.count()).group_by(CVE.severity))).all():
        CVES.labels(sev or "unknown").set(n)
    st = models_status(); m = st["metrics"]
    MODEL_LOADED.set(1 if st["models_loaded"] else 0)
    MODEL_ACC.set(m.get("accuracy", 0)); MODEL_FPR.set(m.get("false_positive_rate", 0)); MODEL_FNR.set(m.get("false_negative_rate", 0))
    s = rl_agent.stats()
    RL_DENIAL.set(s["analyst_denial_rate_last_100"]); RL_FEEDBACK.set(s["total_feedback"])


def render() -> tuple[bytes, str]:
    return generate_latest(registry), CONTENT_TYPE_LATEST
