from app.ml.predictor import predict_alert
from app.ml.rl_agent import rl_agent
from app.models.hitl import HITLAction
from app.models.alert import Alert
from app.models.incident import Incident
from app.services.websocket_manager import manager
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime, timedelta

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


async def process_alert(alert: Alert, db: AsyncSession) -> dict:
    """
    Main alert processing pipeline:
    1. ML prediction (with heuristic fallback)
    2. Risk scoring with explainability
    3. Incident auto-creation
    4. RL-driven response decision
    5. Auto-execute or queue to HITL

    Returns a dict that now includes explanation fields.
    No existing field names have been removed.
    """
    # Step 1 — Prediction
    prediction = predict_alert(
        src_port=alert.src_port,
        dst_port=alert.dst_port,
        confidence=alert.confidence,
        severity=alert.severity,
        mitre_tactic=alert.mitre_tactic,
        alert_type=getattr(alert, "type", None),  # pass alert.type as hint
    )

    attack_type = prediction.get("attack_type", "unknown")

    # Legacy fallback: if predictor returns unknown and alert.type is known, use it
    # (kept for backward compat — predictor.py now does this internally too)
    if attack_type == "unknown" and getattr(alert, "type", None) in TYPE_SCORE:
        attack_type = alert.type
        prediction["attack_type"] = attack_type
        prediction["is_heuristic"] = True
        prediction["heuristic_reason"] = f"Used alert.type='{alert.type}' after ML unknown"

    # Step 2 — Risk scoring with explanation
    risk_score, risk_factors = calculate_risk_score(alert, prediction)

    # Step 3 — Auto-create incident for high/critical alerts
    if alert.severity in ("high", "critical") and risk_score >= 0.3:
        incident = Incident(
            title=f"{attack_type.upper()} from {alert.src_ip}",
            status="open",
            severity=alert.severity,
            alert_ids=[str(alert.id)]  # FIX 6: store as native list; Column(JSON) handles serialization
        )
        db.add(incident)
        await db.commit()

    # Step 4 — RL agent decides action
    state  = rl_agent.get_state(attack_type, risk_score, alert.severity)
    action = rl_agent.choose_action(state)

    # Fall back to rule-based map while RL is still learning
    response = RESPONSE_MAP.get(attack_type, RESPONSE_MAP.get("unknown", RESPONSE_MAP["normal"]))
    if len(rl_agent.rewards) < 50:
        action = response["action"]

    # Build explanation block — additive only, no existing keys removed
    confidence_note = (
        "⚠ Heuristic classification — verify manually"
        if prediction.get("is_heuristic")
        else f"ML-confirmed (XGBoost confidence: {round(prediction.get('confidence', 0) * 100)}%)"
    )

    explanation = {
        "reason": (
            f"Attack type '{attack_type}' with {alert.severity} severity "
            f"produced risk score {risk_score}. "
            f"Response action '{action}' selected by "
            f"{'rule-based map' if len(rl_agent.rewards) < 50 else 'RL agent'}."
        ),
        "risk_factors": risk_factors,
        "recommended_action": action,
        "confidence_note": confidence_note,
        "hitl_required": not response["auto"] or risk_score < response["threshold"],
    }

    print(
        f"🧠 Decision Engine: {attack_type} | risk={risk_score} | action={action} "
        f"| heuristic={prediction.get('is_heuristic', False)}"
    )

    if action == "none":
        return {
            "action": "none",
            "risk_score": risk_score,
            **explanation,
        }

    if response["auto"] and risk_score >= response["threshold"]:
        # Auto-execute + reward RL agent
        next_state = rl_agent.get_state(attack_type, risk_score, alert.severity)
        reward     = rl_agent.reward(True, action, attack_type)
        rl_agent.update(state, action, reward, next_state)
        rl_agent.save()

        await manager.broadcast({
            "event":       "auto_response",
            "action":      action,
            "src_ip":      alert.src_ip,
            "attack_type": attack_type,
            "risk_score":  risk_score,
            "reason":      explanation["reason"],
        })
        return {
            "action":     action,
            "auto":       True,
            "risk_score": risk_score,
            **explanation,
        }

    # Queue to HITL
    hitl = HITLAction(
        action=action,
        target=alert.src_ip,
        risk_score=risk_score,
        triggered_by=f"alert_{alert.id}",
        status="pending",
        expires_at=datetime.utcnow() + timedelta(minutes=30)
    )
    db.add(hitl)
    await db.commit()

    await manager.broadcast({
        "event":       "hitl_required",
        "action":      action,
        "src_ip":      alert.src_ip,
        "attack_type": attack_type,
        "risk_score":  risk_score,
        "reason":      explanation["reason"],
    })

    # FIX 8: Generate a pending Suricata signature for this attack type.
    # Wrapped in try/except — signature failure must never block alert processing.
    try:
        from app.services.signature_generator import generate_signature, SIGNATURE_TEMPLATES
        if attack_type in SIGNATURE_TEMPLATES:
            await generate_signature(attack_type, alert.dst_port, db)
    except Exception as sig_err:
        print(f"⚠️ Signature generation skipped for {attack_type}: {sig_err}")

    return {
        "action":     action,
        "auto":       False,
        "risk_score": risk_score,
        "hitl":       True,
        **explanation,
    }


async def feedback_loop(
    hitl_id: int,
    approved: bool,
    attack_type: str,
    action: str,
    risk_score: float,
):
    """RL feedback loop — unchanged from v1."""
    state      = rl_agent.get_state(attack_type, risk_score, "high")
    next_state = state
    reward     = rl_agent.reward(approved, action, attack_type)
    rl_agent.update(state, action, reward, next_state)

    if len(rl_agent.rewards) % 50 == 0:
        rl_agent.retrain()
    else:
        rl_agent.save()

    print(f"🔄 RL feedback: {'✅ reward' if approved else '❌ punishment'} {reward} for {action}")
