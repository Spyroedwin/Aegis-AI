from app.ml.predictor import predict_alert
from app.ml.rl_agent import rl_agent
from app.models.hitl import HITLAction
from app.models.alert import Alert
from app.models.incident import Incident
from app.services.websocket_manager import manager
from app.ml.features import normalize_type
from app.core.config import settings
from app.core.policy import PolicyError, validate_action
from app.services.response_executor import execute_response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime, timedelta
import asyncio
import json
import logging

log = logging.getLogger("aegis.decision")
INCIDENT_WINDOW = timedelta(minutes=15)

# ─── Scoring tables ────────────────────────────────────────────────────────────
SEVERITY_SCORE = {
    "low":      0.1,
    "medium":   0.3,
    "high":     0.7,
    "critical": 1.0,
}

TYPE_SCORE = {
    "normal":      0.0,
    "port_scan":   0.3,
    "brute_force": 0.7,
    "dos":         0.8,
    "insider":     0.6,
    "c2":          0.9,
    "malware":     1.0,
    "anomaly":     0.4,
    "unknown":     0.3,
}

RESPONSE_MAP = {
    "port_scan":   {"action": "block_ip",     "auto": True,  "threshold": 0.5},
    "brute_force": {"action": "block_ip",     "auto": False, "threshold": 0.7},
    "dos":         {"action": "rate_limit",   "auto": False, "threshold": 0.8},
    "insider":     {"action": "alert_admin",  "auto": False, "threshold": 0.6},
    "c2":          {"action": "isolate_host", "auto": False, "threshold": 0.9},
    "malware":     {"action": "isolate_host", "auto": False, "threshold": 0.9},
    "anomaly":     {"action": "alert_admin",  "auto": False, "threshold": 0.6},
    "normal":      {"action": "none",         "auto": True,  "threshold": 0.0},
    "unknown":     {"action": "alert_admin",  "auto": False, "threshold": 0.5},
}

# Human-readable reason templates for each risk factor
_REASON_TEMPLATES = {
    "severity": {
        "critical": "critical severity (+1.0 weight)",
        "high":     "high severity (+0.7 weight)",
        "medium":   "medium severity (+0.3 weight)",
        "low":      "low severity (+0.1 weight)",
    },
    "type": {
        "malware":     "malware classification carries maximum type score (1.0)",
        "c2":          "C2 classification carries near-maximum type score (0.9)",
        "dos":         "DoS classification carries high type score (0.8)",
        "brute_force": "brute force classification carries elevated type score (0.7)",
        "insider":     "insider threat classification carries elevated type score (0.6)",
        "anomaly":     "anomaly classification carries medium type score (0.4)",
        "port_scan":   "port scan classification carries low-medium type score (0.3)",
        "unknown":     "unknown classification carries default type score (0.3)",
        "normal":      "normal classification carries zero type score",
    },
}


def calculate_risk_score(alert: Alert, prediction: dict) -> tuple[float, list[str]]:
    """
    Calculate risk score and return (score, risk_factors) where risk_factors
    is a list of human-readable strings explaining each contributor.

    Formula: 0.3×severity + 0.4×type + 0.2×confidence + 0.1×anomaly_bonus
    (weights are normalized to ensure score ≤ 1.0)
    """
    severity = alert.severity or "medium"
    attack_type = prediction.get("attack_type", "unknown")
    confidence = prediction.get("confidence", 0.0)
    is_anomaly = prediction.get("anomaly", False)
    anomaly_score = prediction.get("anomaly_score", 0.0)
    is_heuristic = prediction.get("is_heuristic", False)

    severity_score = SEVERITY_SCORE.get(severity, 0.3)
    type_score     = TYPE_SCORE.get(attack_type, 0.3)
    anomaly_bonus  = 0.1 if is_anomaly else 0.0

    risk = (severity_score * 0.3) + (type_score * 0.4) + (confidence * 0.2) + anomaly_bonus
    risk = round(min(risk, 1.0), 3)

    # Build human-readable explanation
    factors = [
        _REASON_TEMPLATES["severity"].get(severity, f"severity={severity}"),
        _REASON_TEMPLATES["type"].get(attack_type, f"attack_type={attack_type}"),
        f"ML confidence {round(confidence * 100)}% (×0.2 weight)",
    ]
    if is_anomaly:
        factors.append(
            f"Isolation Forest anomaly detected (score={round(anomaly_score, 3)}, +0.1 bonus)"
        )
    if is_heuristic:
        reason = prediction.get("heuristic_reason", "heuristic classification")
        factors.append(f"⚠ Classification is heuristic, not ML-confirmed: {reason}")

    return risk, factors


async def _validate_in_background(sig_id: int):
    """Replay-validate a freshly generated signature without delaying alert processing."""
    from app.db.database import AsyncSessionLocal
    from app.models.signature import Signature
    from app.services.sig_validate import validate_signature
    try:
        async with AsyncSessionLocal() as session:
            sig = (await session.execute(select(Signature).where(Signature.id == sig_id))).scalar_one_or_none()
            if sig and sig.status == "pending":
                await validate_signature(session, sig)
    except Exception:  # noqa: BLE001
        log.exception("background validation failed for signature %s", sig_id)


async def _attach_or_create_incident(alert: Alert, attack_type: str, db: AsyncSession):
    """Correlate alerts: same source + attack type within 15 min -> one incident."""
    title = f"{attack_type.upper()} from {alert.src_ip}"
    cutoff = datetime.utcnow() - INCIDENT_WINDOW
    res = await db.execute(
        select(Incident).where(Incident.title == title, Incident.status.in_(["open", "investigating"]))
        .order_by(Incident.id.desc()).limit(1)
    )
    inc = res.scalar_one_or_none()
    created = inc.created_at.replace(tzinfo=None) if inc and inc.created_at else None
    if inc and (created is None or created >= cutoff):
        inc.alert_ids = list(inc.alert_ids or []) + [str(alert.id)]
        if SEVERITY_SCORE.get(alert.severity, 0) > SEVERITY_SCORE.get(inc.severity, 0):
            inc.severity = alert.severity
    else:
        db.add(Incident(title=title, status="open", severity=alert.severity, alert_ids=[str(alert.id)]))
    await db.commit()


async def process_alert(alert: Alert, db: AsyncSession) -> dict:
    """
    1. ML prediction (heuristic fallback, always flagged)
    2. Explainable risk score
    3. Incident correlation
    4. RL-assisted response choice (rule map until the agent has >=50 analyst verdicts)
    5. Auto-execute ONLY safe rule-mapped actions; everything else goes to HITL
    """
    prediction = predict_alert(
        src_port=alert.src_port, dst_port=alert.dst_port, confidence=alert.confidence,
        severity=alert.severity, mitre_tactic=alert.mitre_tactic,
        alert_type=getattr(alert, "type", None),
    )
    attack_type = prediction.get("attack_type", "unknown")
    if attack_type == "unknown":
        hinted = normalize_type(getattr(alert, "type", None))
        if hinted in TYPE_SCORE:
            attack_type = hinted
            prediction.update(attack_type=hinted, is_heuristic=True,
                              heuristic_reason=f"Used alert.type='{hinted}' after ML unknown")

    risk_score, risk_factors = calculate_risk_score(alert, prediction)

    if alert.severity in ("high", "critical") and risk_score >= 0.3:
        await _attach_or_create_incident(alert, attack_type, db)

    response = RESPONSE_MAP.get(attack_type, RESPONSE_MAP["unknown"])
    state = rl_agent.get_state(attack_type, risk_score, alert.severity)
    rl_ready = rl_agent.n_feedback >= 50
    if rl_ready:
        action, explored = rl_agent.choose_action(state)
    else:
        action, explored = response["action"], False

    confidence_note = (
        "Heuristic classification - verify manually" if prediction.get("is_heuristic")
        else f"ML-confirmed (XGBoost confidence: {round(prediction.get('confidence', 0) * 100)}%)"
    )
    auto_ok = (response["auto"] and risk_score >= response["threshold"]
               and action == response["action"] and not explored)
    explanation = {
        "reason": (f"Attack type '{attack_type}' with {alert.severity} severity produced risk score "
                   f"{risk_score}. Action '{action}' selected by {'RL agent' if rl_ready else 'rule-based map'}"
                   f"{' (exploratory)' if explored else ''}."),
        "risk_factors": risk_factors,
        "recommended_action": action,
        "confidence_note": confidence_note,
        "hitl_required": not auto_ok,
    }
    log.info("decision: %s risk=%s action=%s auto=%s heuristic=%s",
             attack_type, risk_score, action, auto_ok, prediction.get("is_heuristic", False))

    if action == "none":
        return {"action": "none", "risk_score": risk_score, **explanation}

    # Never queue or run a response against an address policy forbids (own server, gateway, ...):
    # downgrade to a pure notification instead of silently dropping the alert.
    try:
        validate_action(action, alert.src_ip)
    except PolicyError as e:
        explanation["reason"] += f" Response downgraded to alert_admin: {e}."
        action, auto_ok = "alert_admin", False

    if auto_ok:
        # No RL reward here: nobody judged this action, rewarding it would just
        # reinforce the agent's own output.
        result = await execute_response(action=action, target=alert.src_ip, risk_score=risk_score,
                                        attack_type=attack_type, approved_by="auto", db=db)
        await manager.broadcast({"event": "auto_response", "action": action, "src_ip": alert.src_ip,
                                 "attack_type": attack_type, "risk_score": risk_score,
                                 "success": result.get("success"), "reason": explanation["reason"]})
        return {"action": action, "auto": True, "executed": result.get("success"),
                "risk_score": risk_score, **explanation}

    dup = await db.execute(select(HITLAction).where(
        HITLAction.status == "pending", HITLAction.action == action, HITLAction.target == alert.src_ip))
    if dup.scalars().first() is None:
        db.add(HITLAction(
            action=action, target=alert.src_ip, risk_score=risk_score,
            triggered_by=f"alert_{alert.id}", status="pending",
            expires_at=datetime.utcnow() + timedelta(minutes=30),
            context=json.dumps({"state": state, "attack_type": attack_type,
                                "severity": alert.severity, "explored": explored}),
        ))
        await db.commit()
        await manager.broadcast({"event": "hitl_required", "action": action, "src_ip": alert.src_ip,
                                 "attack_type": attack_type, "risk_score": risk_score,
                                 "reason": explanation["reason"]})
        try:
            from app.services.signature_generator import generate_signature, SIGNATURE_TEMPLATES
            if attack_type in SIGNATURE_TEMPLATES:
                sig = await generate_signature(attack_type, alert.dst_port, db)
                if sig is not None and settings.SIG_AUTOVALIDATE:
                    asyncio.create_task(_validate_in_background(sig.id))
        except Exception as e:  # noqa: BLE001 - never block alert processing
            log.warning("signature generation skipped for %s: %s", attack_type, e)

    return {"action": action, "auto": False, "risk_score": risk_score, "hitl": True, **explanation}


async def feedback_loop(hitl_id: int, approved: bool, attack_type: str, action: str,
                        risk_score: float, context: str | dict | None = None):
    """Feed an analyst verdict back to the RL agent using the ORIGINAL decision state.
    Manual/pseudo-attack actions are outside the agent's action space and carry no learnable state."""
    if action not in rl_agent.actions:
        return
    ctx = {}
    if isinstance(context, str) and context:
        try:
            ctx = json.loads(context)
        except ValueError:
            pass
    elif isinstance(context, dict):
        ctx = context
    attack_type = ctx.get("attack_type", attack_type)
    state = ctx.get("state") or rl_agent.get_state(attack_type, risk_score, ctx.get("severity", "high"))
    retrained = rl_agent.record_feedback(state, action, approved, attack_type)
    log.info("RL feedback hitl=%s approved=%s state=%s retrained=%s", hitl_id, approved, state, retrained)
