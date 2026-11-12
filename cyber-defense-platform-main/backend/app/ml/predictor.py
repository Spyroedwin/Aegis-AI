"""Inference: XGBoost classifier + Isolation Forest anomaly detector.

Models are loaded lazily, can be hot-reloaded with reload_models() after a
retrain, and every failure degrades to a clearly-flagged heuristic.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from pathlib import Path

import joblib
from xgboost import XGBClassifier

from app.ml.features import CLASSES, FEATURE_SCHEMA_VERSION, KNOWN_ALERT_TYPES, build_features, normalize_type

log = logging.getLogger("aegis.predictor")
MODEL_DIR = Path(os.getenv("AEGIS_MODEL_DIR", "app/ml/models"))

_lock = threading.RLock()
_iso = None
_xgb = None
_classes: list[str] = list(CLASSES)
_metrics: dict = {}
_error: str | None = None


def _verify_manifest() -> None:
    """Refuse to load artifacts that do not match the recorded checksums or feature schema."""
    mf = MODEL_DIR / "manifest.json"
    if not mf.exists():
        raise ValueError("manifest.json missing - artifacts are unverifiable; retrain")
    m = json.loads(mf.read_text())
    if m.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise ValueError(f"feature schema {m.get('feature_schema_version')} != code schema {FEATURE_SCHEMA_VERSION}; retrain")
    for name, sha in m.get("artifacts", {}).items():
        actual = hashlib.sha256((MODEL_DIR / name).read_bytes()).hexdigest()
        if actual != sha:
            raise ValueError(f"checksum mismatch for {name} (file changed since training)")


def reload_models() -> bool:
    """(Re)load models from disk. Returns True when both models are usable."""
    global _iso, _xgb, _classes, _metrics, _error
    with _lock:
        try:
            _verify_manifest()
            iso = joblib.load(MODEL_DIR / "isolation_forest.joblib")
            xgb = XGBClassifier()
            xgb.load_model(str(MODEL_DIR / "xgboost.ubj"))
            classes = json.loads((MODEL_DIR / "classes.json").read_text())
            if xgb.n_classes_ != len(classes):
                raise ValueError(f"xgboost has {xgb.n_classes_} classes, classes.json has {len(classes)}")
            if xgb.n_features_in_ != build_features(0, 0, 0).shape[1]:
                raise ValueError("model was trained on a different feature set - retrain required")
            _iso, _xgb, _classes, _error = iso, xgb, classes, None
            mp = MODEL_DIR / "metrics.json"
            _metrics = json.loads(mp.read_text()) if mp.exists() else {}
            log.info("ML models loaded (%s)", _metrics.get("model_version", "unversioned"))
            return True
        except Exception as e:  # noqa: BLE001
            _iso = _xgb = None
            _error = f"{type(e).__name__}: {e}"
            log.warning("ML models not loaded: %s", _error)
            return False


def ensure_models() -> bool:
    """Load if possible; if nothing on disk, train the bootstrap set once."""
    if reload_models():
        return True
    try:
        from app.ml.train_models import train_and_save
        log.warning("No usable models on disk - training bootstrap models")
        train_and_save()
        return reload_models()
    except Exception as e:  # noqa: BLE001
        log.error("bootstrap training failed: %s", e)
        return False


def models_manifest() -> dict:
    try:
        return json.loads((MODEL_DIR / "manifest.json").read_text())
    except (OSError, ValueError):
        return {}


def models_status() -> dict:
    with _lock:
        return {
            "models_loaded": _xgb is not None and _iso is not None,
            "classes": list(_classes),
            "metrics": dict(_metrics),
            "error": _error,
        }


def _heuristic_classify(src_port, dst_port, confidence, severity, alert_type, why="ML unavailable") -> dict:
    dp = dst_port or 0
    atype = normalize_type(alert_type)
    base = {"anomaly": False, "anomaly_score": 0.0, "confidence": float(confidence or 0.0), "is_heuristic": True}
    if atype in KNOWN_ALERT_TYPES and atype != "normal":
        return {**base, "attack_type": atype, "heuristic_reason": f"{why}; used sensor alert.type='{atype}'"}
    if dp in (22, 2222, 3389, 3388):
        return {**base, "anomaly": True, "attack_type": "brute_force", "heuristic_reason": f"dst_port={dp} remote-access service"}
    if dp in (53, 853) and (confidence or 0) > 0.5:
        return {**base, "anomaly": True, "attack_type": "c2", "heuristic_reason": "DNS with high confidence"}
    if severity in ("critical", "high") and (confidence or 0) > 0.7:
        return {**base, "anomaly": True, "attack_type": "anomaly", "heuristic_reason": f"{severity} severity, high confidence"}
    return {**base, "attack_type": "unknown", "heuristic_reason": "no ML or heuristic match"}


def predict_alert(src_port, dst_port, confidence, severity=None, mitre_tactic=None, alert_type=None) -> dict:
    with _lock:
        iso, xgb, classes = _iso, _xgb, _classes
    if iso is None or xgb is None:
        return _heuristic_classify(src_port, dst_port, confidence, severity, alert_type)
    try:
        x = build_features(src_port, dst_port, confidence, severity, mitre_tactic)
        score = float(iso.decision_function(x)[0])
        is_anom = bool(iso.predict(x)[0] == -1)
        proba = xgb.predict_proba(x)[0]
        idx = int(proba.argmax())
        label, conf = classes[idx], float(proba[idx])

        # The sensor already raised this as an alert; the classifier saying
        # "normal" must not silently swallow a detection.
        hint = normalize_type(alert_type)
        if label == "normal" and hint in KNOWN_ALERT_TYPES and hint != "normal":
            h = _heuristic_classify(src_port, dst_port, confidence, severity, alert_type, "ML said normal")
            h["anomaly"], h["anomaly_score"] = is_anom, score
            return h
        return {"anomaly": is_anom, "anomaly_score": score, "attack_type": label,
                "confidence": conf, "is_heuristic": False}
    except Exception as e:  # noqa: BLE001
        log.exception("prediction failed")
        h = _heuristic_classify(src_port, dst_port, confidence, severity, alert_type, f"ML error: {e}")
        h["error"] = str(e)
        return h
