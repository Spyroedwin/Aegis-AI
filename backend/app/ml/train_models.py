"""Train / retrain the Isolation Forest + XGBoost pair and write metrics.

Data sources
  * bootstrap profiles (synthetic, per attack class) - always available
  * labelled alerts from the database (real sensor output) - added when present

Honesty note: metrics computed on the synthetic bootstrap are NOT a claim of
real-world accuracy. They are written with data_source so the API/UI can say so.
Drop real labelled flows into the DB (or extend load_external()) to replace it.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from app.ml.features import CLASSES, FEATURE_NAMES, SEVERITY_RANK, build_features

log = logging.getLogger("aegis.train")
MODEL_DIR = Path(os.getenv("AEGIS_MODEL_DIR", "app/ml/models"))
SEVERITIES = list(SEVERITY_RANK)


def _profile(rng, n, dst_ports, src_ephemeral, conf, sev_w, mitre):
    rows = []
    for _ in range(n):
        dp = int(rng.choice(dst_ports)) if rng.random() > 0.12 else int(rng.integers(1, 65535))
        sp = int(rng.integers(32768, 65535)) if rng.random() < src_ephemeral else int(rng.integers(1, 32768))
        c = float(np.clip(rng.normal(*conf), 0.05, 1.0))
        sev = str(rng.choice(SEVERITIES, p=sev_w))
        mt = rng.choice(mitre) if rng.random() > 0.15 else "TA0001"
        rows.append((sp, dp, c, sev, mt))
    return rows


def synthetic_dataset(per_class: int = 1500, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    spec = {
        "brute_force": ([22, 3389, 21, 23, 445], 0.9, (0.75, 0.15), [.05, .2, .5, .25], ["TA0006"]),
        "port_scan":   ([80, 443, 22, 21, 3306, 8080, 135], 0.85, (0.55, 0.2), [.35, .4, .2, .05], ["TA0043"]),
        "dos":         ([80, 443, 53, 8080], 0.7, (0.85, 0.1), [.0, .1, .4, .5], ["TA0040"]),
        "c2":          ([443, 53, 4444, 8443, 1337], 0.9, (0.8, 0.12), [.0, .1, .45, .45], ["TA0011"]),
        "malware":     ([445, 135, 139, 4444, 80], 0.8, (0.88, 0.1), [.0, .05, .35, .6], ["TA0002", "TA0001"]),
        "insider":     ([445, 3389, 22, 1433, 5432], 0.5, (0.65, 0.18), [.1, .35, .4, .15], ["TA0008", "TA0004"]),
        "normal":      ([80, 443, 53, 22, 8080, 25], 0.95, (0.25, 0.15), [.65, .25, .08, .02], ["TA0001"]),
    }
    frames = []
    for label, (ports, eph, conf, sevw, mitre) in spec.items():
        rows = _profile(rng, per_class, ports, eph, conf, sevw, mitre)
        d = pd.DataFrame(rows, columns=["src_port", "dst_port", "confidence", "severity", "mitre_tactic"])
        d["label"] = label
        frames.append(d)
    return pd.concat(frames, ignore_index=True)


def load_external(alerts: Optional[list[dict]]) -> Optional[pd.DataFrame]:
    if not alerts:
        return None
    d = pd.DataFrame(alerts)
    d = d[d["label"].isin(CLASSES)]
    return d if len(d) >= 50 else None


def _matrix(df: pd.DataFrame) -> np.ndarray:
    return np.vstack([
        build_features(r.src_port, r.dst_port, r.confidence, r.severity, r.mitre_tactic)[0]
        for r in df.itertuples()
    ])


def _atomic_dump(obj, path: Path):
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    os.close(fd)
    joblib.dump(obj, tmp)
    os.replace(tmp, path)


def train_and_save(alerts: Optional[list[dict]] = None,
                   should_cancel: Callable[[], bool] = lambda: False) -> dict:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    base = synthetic_dataset()
    ext = load_external(alerts)
    df = pd.concat([base, ext], ignore_index=True) if ext is not None else base
    source = "synthetic_bootstrap+db_alerts" if ext is not None else "synthetic_bootstrap"

    X = _matrix(df)
    class_to_int = {c: i for i, c in enumerate(CLASSES)}
    y = df["label"].map(class_to_int).to_numpy(dtype=int)
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    if should_cancel():
        raise InterruptedError("training cancelled")

    # Isolation Forest is fit on NORMAL traffic only, so attacks are the outliers.
    normal_id = class_to_int["normal"]
    iso = IsolationForest(n_estimators=200, contamination=0.03, random_state=42, n_jobs=-1)
    iso.fit(X_tr[y_tr == normal_id])
    if should_cancel():
        raise InterruptedError("training cancelled")

    xgb = XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.1, subsample=0.9,
                        objective="multi:softprob", num_class=len(CLASSES),
                        eval_metric="mlogloss", random_state=42, n_jobs=-1)
    xgb.fit(X_tr, y_tr)
    pred = xgb.predict(X_te)
    acc = float(accuracy_score(y_te, pred))

    is_att_true = y_te != normal_id
    is_att_pred = pred != normal_id
    fpr = float(np.mean(is_att_pred[~is_att_true])) if (~is_att_true).any() else 0.0
    fnr = float(np.mean(~is_att_pred[is_att_true])) if is_att_true.any() else 0.0
    iso_flag = iso.predict(X_te) == -1
    iso_fpr = float(np.mean(iso_flag[~is_att_true]))
    iso_tpr = float(np.mean(iso_flag[is_att_true]))

    prev = {}
    mpath = MODEL_DIR / "metrics.json"
    if mpath.exists():
        try:
            prev = json.loads(mpath.read_text())
        except Exception:
            pass
    n = int(prev.get("train_runs", 0)) + 1
    metrics = {
        "accuracy": round(acc, 4), "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "isolation_forest": {"flag_rate_on_normal": round(iso_fpr, 4), "flag_rate_on_attacks": round(iso_tpr, 4)},
        "model_version": f"v1.{n}", "train_runs": n,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "samples": int(len(df)), "data_source": source,
        "features": FEATURE_NAMES, "classes": CLASSES,
        "metrics_note": "holdout split of the training distribution; synthetic bootstrap data is not real-world accuracy"
                        if ext is None else "holdout split; includes real DB alerts",
    }
    _atomic_dump(iso, MODEL_DIR / "isolation_forest.joblib")
    xgb.save_model(str(MODEL_DIR / "xgboost.ubj"))
    (MODEL_DIR / "classes.json").write_text(json.dumps(CLASSES))
    mpath.write_text(json.dumps(metrics, indent=2))
    log.info("trained: acc=%.3f fpr=%.3f fnr=%.3f source=%s", acc, fpr, fnr, source)
    return metrics


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(json.dumps(train_and_save(), indent=2))
