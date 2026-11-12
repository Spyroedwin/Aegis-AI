"""Honeypot telemetry ingestion (OpenCanary). Any interaction with a honeypot is high-signal by
construction (nothing legitimate should touch it), so events become 'honeypot' alerts that flow
through the normal decision pipeline."""
import hmac
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.database import get_db
from app.models.alert import Alert
from app.services.audit import audit
from app.services.decision_engine import process_alert
from app.services.websocket_manager import manager

router = APIRouter()
log = logging.getLogger("aegis.honeypot")

# OpenCanary logtype -> (service, dst_port fallback, mitre tactic)
LOGTYPES = {
    1000: ("boot", None, None), 1001: ("msg", None, None),
    2000: ("ftp", 21, "TA0006"), 3000: ("http", 80, "TA0043"), 3001: ("http-proxy", 8080, "TA0043"),
    4000: ("ssh", 22, "TA0006"), 4001: ("ssh", 22, "TA0006"), 4002: ("ssh", 22, "TA0006"),
    5000: ("smb", 445, "TA0008"), 6001: ("telnet", 23, "TA0006"), 8001: ("mysql", 3306, "TA0006"),
    9001: ("mssql", 1433, "TA0006"), 11001: ("rdp", 3389, "TA0006"), 14001: ("vnc", 5900, "TA0006"),
    7001: ("ntp", 123, "TA0043"), 12001: ("sip", 5060, "TA0043"), 16001: ("tcpbanner", None, "TA0043"),
}
IGNORE = {1000, 1001}   # boot / free-text messages


def map_event(evt: dict) -> dict | None:
    """Normalise one OpenCanary JSON record into an AlertCreate-shaped dict (None = not an attacker event)."""
    lt = evt.get("logtype")
    if lt in IGNORE or not evt.get("src_host") or evt.get("src_host") in ("", "127.0.0.1"):
        return None
    service, default_port, tactic = LOGTYPES.get(lt, ("unknown", None, "TA0001"))
    logdata = evt.get("logdata") or {}
    detail = []
    if logdata.get("USERNAME"):
        detail.append(f"user={str(logdata['USERNAME'])[:40]}")
    if logdata.get("PATH"):
        detail.append(f"path={str(logdata['PATH'])[:80]}")
    ts = evt.get("utc_time") or evt.get("local_time")
    try:
        event_time = datetime.fromisoformat(ts.replace(" ", "T")).replace(tzinfo=timezone.utc) if ts else None
    except (ValueError, AttributeError):
        event_time = None
    sev = "critical" if service in ("ssh", "rdp", "smb", "mssql", "mysql") and logdata.get("USERNAME") else "high"
    return {"severity": sev, "type": "honeypot", "src_ip": evt["src_host"], "dst_ip": evt.get("dst_host") or "0.0.0.0",
            "src_port": int(evt["src_port"]) if str(evt.get("src_port", "")).isdigit() and int(evt["src_port"]) > 0 else None,
            "dst_port": int(evt["dst_port"]) if str(evt.get("dst_port", "")).isdigit() and int(evt["dst_port"]) > 0 else default_port,
            "confidence": 0.95, "mitre_tactic": tactic,
            "description": f"Honeypot {service} interaction ({evt.get('node_id', 'honeypot')}) " + " ".join(detail),
            "raw_log": json.dumps(evt)[:1000], "event_time": event_time}


@router.post("/events")
async def ingest(event: dict, x_honeypot_token: str = Header(None), db: AsyncSession = Depends(get_db)):
    """Authenticated by a shared secret (HONEYPOT_TOKEN), because honeypots should not hold user JWTs."""
    if not settings.HONEYPOT_TOKEN:
        raise HTTPException(status_code=503, detail="honeypot ingestion disabled: set HONEYPOT_TOKEN")
    if not x_honeypot_token or not hmac.compare_digest(x_honeypot_token, settings.HONEYPOT_TOKEN):
        raise HTTPException(status_code=401, detail="bad honeypot token")
    data = map_event(event)
    if not data:
        return {"ignored": True}
    event_time = data.pop("event_time")
    alert = Alert(**data)
    if event_time:
        alert.timestamp = event_time
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    await manager.broadcast({"id": alert.id, "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
                             "severity": alert.severity, "type": alert.type, "src_ip": alert.src_ip,
                             "dst_ip": alert.dst_ip, "confidence": alert.confidence, "mitre_tactic": alert.mitre_tactic})
    try:
        await process_alert(alert, db)
    except Exception:  # noqa: BLE001
        log.exception("process_alert failed for honeypot alert %s", alert.id)
    return {"alert_id": alert.id}
