import pickle
import numpy as np
import os

MODEL_DIR = "app/ml/models"

def load_models():
    with open(f"{MODEL_DIR}/isolation_forest.pkl", "rb") as f:
        iso = pickle.load(f)
    with open(f"{MODEL_DIR}/xgboost.pkl", "rb") as f:
        xgb = pickle.load(f)
    with open(f"{MODEL_DIR}/label_encoders.pkl", "rb") as f:
        encoders = pickle.load(f)
    return iso, xgb, encoders

try:
    iso_model, xgb_model, encoders = load_models()
    models_loaded = True
    print("✅ ML models loaded successfully")
except Exception as e:
    models_loaded = False
    encoders = {}
    print(f"⚠️ Models not loaded: {e}")


# ─── Heuristic fallback classifier ────────────────────────────────────────────
def _heuristic_classify(
    src_port: int,
    dst_port: int,
    confidence: float,
    severity: str | None,
    alert_type: str | None,
) -> dict:
    """
    Rule-based fallback when ML returns 'unknown'.
    Returns classification with is_heuristic=True so callers can flag it clearly.
    Never fakes ML accuracy — always marks heuristic classifications explicitly.
    """
    sp = src_port or 0
    dp = dst_port or 0

    # If the incoming alert already has a known type, trust it over raw heuristics just trust me bro
    KNOWN_TYPES = {"port_scan", "brute_force", "dos", "c2", "malware", "insider", "anomaly"}
    if alert_type and alert_type.lower() in KNOWN_TYPES:
        return {
            "anomaly": False,
            "anomaly_score": 0.0,
            "attack_type": alert_type.lower(),
            "confidence": confidence,
            "is_heuristic": True,
            "heuristic_reason": f"ML returned unknown; used alert.type='{alert_type}'"
        }

    # Port-based heuristics we are back at it again
    SSH_PORTS  = {22, 2222}
    RDP_PORTS  = {3389, 3388}
    DNS_PORTS  = {53, 853}
    AUTH_PORTS = {21, 23, 25, 110, 143, 389, 445, 1433, 3306, 5432}

    if dp in SSH_PORTS or dp in RDP_PORTS:
        return {
            "anomaly": True,
            "anomaly_score": -0.3,
            "attack_type": "brute_force",
            "confidence": min(0.6, confidence + 0.1),
            "is_heuristic": True,
            "heuristic_reason": f"dst_port={dp} is SSH/RDP; inferred brute_force"
        }

    if dp in DNS_PORTS and confidence > 0.5:
        return {
            "anomaly": True,
            "anomaly_score": -0.4,
            "attack_type": "c2",
            "confidence": min(0.55, confidence),
            "is_heuristic": True,
            "heuristic_reason": f"dst_port={dp} (DNS) with high confidence; possible C2 beaconing"
        }

    if dp in AUTH_PORTS:
        return {
            "anomaly": False,
            "anomaly_score": 0.0,
            "attack_type": "brute_force",
            "confidence": min(0.5, confidence),
            "is_heuristic": True,
            "heuristic_reason": f"dst_port={dp} is auth service; inferred brute_force"
        }

    # Many ports scanned from same source → port scan srsly how many ports do we have to check before we call it a port scan
    if sp > 1024 and dp < 1024:
        return {
            "anomaly": False,
            "anomaly_score": 0.0,
            "attack_type": "port_scan",
            "confidence": min(0.5, confidence),
            "is_heuristic": True,
            "heuristic_reason": "ephemeral src_port + low dst_port; inferred port_scan"
        }

    # High confidence + critical/high severity → suspicious anomaly yea some straightforward logic here, if the model is confident and the severity is high, we should flag it as an anomaly
    if confidence > 0.7 and severity in ("critical", "high"):
        return {
            "anomaly": True,
            "anomaly_score": -0.5,
            "attack_type": "anomaly",
            "confidence": confidence,
            "is_heuristic": True,
            "heuristic_reason": f"High confidence ({confidence}) + {severity} severity; flagged as anomaly"
        }

    # No heuristic matched damn bro we tried everything, we really did, but nothing matched, so we return unknown
    return {
        "anomaly": False,
        "anomaly_score": 0.0,
        "attack_type": "unknown",
        "confidence": confidence,
        "is_heuristic": True,
        "heuristic_reason": "No ML or heuristic match; classification is unknown"
    }


def predict_alert(
    src_port: int,
    dst_port: int,
    confidence: float,
    severity: str | None = None,
    mitre_tactic: str | None = None,
    alert_type: str | None = None,
) -> dict:
    """
    Predict attack type and anomaly status for an alert.

    Priority:
    1. ML models (XGBoost + Isolation Forest) — most accurate
    2. Heuristic fallback if ML returns 'unknown'
    3. Explicit alert_type field as last resort

    Returns:
        dict with keys: anomaly, anomaly_score, attack_type, confidence,
                        is_heuristic (True if fallback was used)
    """
    if not models_loaded:
        return _heuristic_classify(src_port, dst_port, confidence, severity, alert_type)

    try:
        features = np.array([[src_port or 0, dst_port or 0, confidence]])

        # Anomaly detection cause we dont know what we dont know
        anomaly_score = iso_model.decision_function(features)[0]
        is_anomaly = iso_model.predict(features)[0] == -1

        # Attack classification damn we got em
        attack_type_enc = int(xgb_model.predict(features)[0])
        int_to_class = encoders.get("int_to_class", {})
        attack_type = int_to_class.get(attack_type_enc, "unknown")

        proba = xgb_model.predict_proba(features)[0]
        attack_confidence = float(max(proba))

        # If ML returned unknown, fall through to heuristics yea go ahead and use the heuristics, we need to have a fallback
        if attack_type == "unknown":
            heuristic = _heuristic_classify(src_port, dst_port, confidence, severity, alert_type)
            # Keep the ML anomaly score since it came from the actual model some real shit right here, we don't want to lose the anomaly score from the ML model, even if we are using heuristics for classification
            heuristic["anomaly"] = bool(is_anomaly)
            heuristic["anomaly_score"] = float(anomaly_score)
            return heuristic

        return {
            "anomaly": bool(is_anomaly),
            "anomaly_score": float(anomaly_score),
            "attack_type": attack_type,
            "confidence": attack_confidence,
            "is_heuristic": False,
        }
    except Exception as e:
        return {
            "anomaly": False,
            "anomaly_score": 0.0,
            "attack_type": "unknown",
            "confidence": 0.0,
            "is_heuristic": True,
            "heuristic_reason": f"ML prediction error: {e}",
            "error": str(e),
        }
