"""Train / retrain the Isolation Forest + XGBoost pair, evaluate honestly, write a manifest.

Data sources (each recorded in manifest.json with provenance):
  * synthetic bootstrap campaigns   - always available, NOT real-world evidence
  * analyst-VERIFIED alerts from the DB (approved HITL actions / true- or false-positive dispositions)
    - never raw sensor labels, which would train the model on its own output
  * an operator-supplied labelled CSV (canonical columns) with dataset name + sha256 recorded

Evaluation splits by *campaign* (all rows of one attack campaign/source live on one side), so the
holdout measures generalisation to unseen campaigns rather than memorised near-duplicates.
Labels outside CLASSES are rejected, never silently mapped to 'normal'.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from xgboost import XGBClassifier

from app.ml.features import CLASSES, FEATURE_NAMES, FEATURE_SCHEMA_VERSION, SEVERITY_RANK, build_features

log = logging.getLogger("aegis.train")
MODEL_DIR = Path(os.getenv("AEGIS_MODEL_DIR", "app/ml/models"))
SEVERITIES = list(SEVERITY_RANK)
REQUIRED_COLS = ["src_port", "dst_port", "confidence", "severity", "mitre_tactic", "label"]
ARTIFACTS = ["isolation_forest.joblib", "xgboost.ubj", "classes.json"]
TEST_FRACTION = 0.2
SEED = 42


# ── data ──────────────────────────────────────────────────────────────────────
def synthetic_dataset(campaigns_per_class: int = 30, rows_per_campaign: int = 50, seed: int = SEED) -> pd.DataFrame:
    """Per-class attack *campaigns*; each campaign has its own jitter and port subset."""
    rng = np.random.default_rng(seed)
    spec = {
        "brute_force": ([22, 3389, 21, 23, 445], 0.9, 0.75, [.05, .2, .5, .25], ["TA0006"]),
        "port_scan":   ([80, 443, 22, 21, 3306, 8080, 135], 0.85, 0.55, [.35, .4, .2, .05], ["TA0043"]),
        "dos":         ([80, 443, 53, 8080], 0.7, 0.85, [.0, .1, .4, .5], ["TA0040"]),
        "c2":          ([443, 53, 4444, 8443, 1337], 0.9, 0.8, [.0, .1, .45, .45], ["TA0011"]),
        "malware":     ([445, 135, 139, 4444, 80], 0.8, 0.88, [.0, .05, .35, .6], ["TA0002", "TA0001"]),
        "insider":     ([445, 3389, 22, 1433, 5432], 0.5, 0.65, [.1, .35, .4, .15], ["TA0008", "TA0004"]),
        "normal":      ([80, 443, 53, 22, 8080, 25], 0.95, 0.25, [.65, .25, .08, .02], ["TA0001"]),
    }
    rows = []
    for label, (ports, eph, cmean, sevw, mitre) in spec.items():
        for c in range(campaigns_per_class):
            pool = list(rng.choice(ports, size=max(2, len(ports) - int(rng.integers(0, 3))), replace=False))
            shift = rng.normal(0, 0.08)
            for _ in range(rows_per_campaign):
                dp = int(rng.choice(pool)) if rng.random() > 0.12 else int(rng.integers(1, 65535))
                sp = int(rng.integers(32768, 65535)) if rng.random() < eph else int(rng.integers(1, 32768))
                conf = float(np.clip(rng.normal(cmean + shift, 0.15), 0.05, 1.0))
                rows.append((sp, dp, conf, str(rng.choice(SEVERITIES, p=sevw)),
                             rng.choice(mitre) if rng.random() > 0.15 else "TA0001", label, f"syn-{label}-{c}"))
    df = pd.DataFrame(rows, columns=REQUIRED_COLS + ["campaign"])
    df["dataset"] = "synthetic_bootstrap"
    return df


def load_csv(path: str | Path, dataset_name: str) -> tuple[pd.DataFrame, dict]:
    path = Path(path)
    df = pd.read_csv(path)
    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        raise ValueError(f"{path.name}: missing required columns {missing}")
    bad = sorted(set(df["label"].astype(str)) - set(CLASSES))
    if bad:
        raise ValueError(f"{path.name}: unmapped labels {bad}. Map them to {CLASSES} explicitly; "
                         "unknown labels are never defaulted to 'normal'.")
    if "campaign" not in df.columns:
        df["campaign"] = "csv-" + (df.index // 50).astype(str)
    df["campaign"] = dataset_name + "-" + df["campaign"].astype(str)
    df["dataset"] = dataset_name
    prov = {"dataset": dataset_name, "file": path.name, "sha256": _sha256_bytes(path.read_bytes()),
            "rows": int(len(df)), "label_counts": df["label"].value_counts().to_dict()}
    return df, prov


def _verified_alerts(alerts: Optional[list[dict]]) -> Optional[pd.DataFrame]:
    """Only analyst-verified rows (the caller guarantees this) with valid labels, >=50 of them."""
    if not alerts:
        return None
    d = pd.DataFrame(alerts)
    d = d[d["label"].isin(CLASSES)].copy()
    if len(d) < 50:
        return None
    d["campaign"] = "db-" + d.get("group", pd.Series(["x"] * len(d))).astype(str)
    d["dataset"] = "db_verified_alerts"
    return d[REQUIRED_COLS + ["campaign", "dataset"]]


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _matrix(df: pd.DataFrame) -> np.ndarray:
    return np.vstack([build_features(r.src_port, r.dst_port, r.confidence, r.severity, r.mitre_tactic)[0]
                      for r in df.itertuples()])


def campaign_split(df: pd.DataFrame, seed: int = SEED) -> tuple[np.ndarray, np.ndarray]:
    """Boolean train/test masks where every campaign is wholly in one side, per class."""
    rng = np.random.default_rng(seed)
    test_campaigns = set()
    for label, g in df.groupby("label"):
        camps = sorted(g["campaign"].unique())
        rng.shuffle(camps)
        k = max(1, int(round(len(camps) * TEST_FRACTION))) if len(camps) > 1 else 0
        test_campaigns.update(camps[:k])
    is_test = df["campaign"].isin(test_campaigns).to_numpy()
    return ~is_test, is_test


def expected_calibration_error(proba: np.ndarray, y: np.ndarray, bins: int = 10) -> float:
    conf, pred = proba.max(1), proba.argmax(1)
    correct = (pred == y).astype(float)
    ece, edges = 0.0, np.linspace(0, 1, bins + 1)
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            ece += m.mean() * abs(correct[m].mean() - conf[m].mean())
    return float(ece)


# ── training ──────────────────────────────────────────────────────────────────
def _atomic_dump(obj, path: Path):
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    os.close(fd)
    joblib.dump(obj, tmp)
    os.replace(tmp, path)


def train_and_save(alerts: Optional[list[dict]] = None, should_cancel: Callable[[], bool] = lambda: False,
                   csv_path: str | None = None, csv_dataset_name: str = "external_csv") -> dict:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    frames, provenance = [synthetic_dataset()], [{"dataset": "synthetic_bootstrap", "rows": None, "real_world": False}]
    if csv_path:
        d, prov = load_csv(csv_path, csv_dataset_name)
        frames.append(d); provenance.append({**prov, "real_world": True})
    ver = _verified_alerts(alerts)
    if ver is not None:
        frames.append(ver)
        provenance.append({"dataset": "db_verified_alerts", "rows": int(len(ver)), "real_world": True,
                           "label_policy": "analyst-approved HITL actions and true/false-positive dispositions only"})
    df = pd.concat(frames, ignore_index=True)
    provenance[0]["rows"] = int((df["dataset"] == "synthetic_bootstrap").sum())
    source = "+".join(p["dataset"] for p in provenance)

    X = _matrix(df)
    c2i = {c: i for i, c in enumerate(CLASSES)}
    y = df["label"].map(c2i).to_numpy(dtype=int)
    tr, te = campaign_split(df)
    X_tr, X_te, y_tr, y_te = X[tr], X[te], y[tr], y[te]
    if should_cancel():
        raise InterruptedError("training cancelled")

    normal_id = c2i["normal"]
    iso = IsolationForest(n_estimators=200, contamination=0.03, random_state=SEED, n_jobs=-1)
    iso.fit(X_tr[y_tr == normal_id])
    if should_cancel():
        raise InterruptedError("training cancelled")

    xgb = XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.1, subsample=0.9, objective="multi:softprob",
                        num_class=len(CLASSES), eval_metric="mlogloss", random_state=SEED, n_jobs=-1)
    xgb.fit(X_tr, y_tr)
    proba = xgb.predict_proba(X_te)
    pred = proba.argmax(1)

    labels = list(range(len(CLASSES)))
    p, r, f1, sup = precision_recall_fscore_support(y_te, pred, labels=labels, zero_division=0)
    per_class = {CLASSES[i]: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4),
                              "f1": round(float(f1[i]), 4), "support": int(sup[i])} for i in labels}
    att_true, att_pred = y_te != normal_id, pred != normal_id
    fpr = float(np.mean(att_pred[~att_true])) if (~att_true).any() else 0.0
    fnr = float(np.mean(~att_pred[att_true])) if att_true.any() else 0.0
    iso_flag = iso.predict(X_te) == -1

    prev = {}
    mpath = MODEL_DIR / "metrics.json"
    if mpath.exists():
        try:
            prev = json.loads(mpath.read_text())
        except ValueError:
            pass
    n = int(prev.get("train_runs", 0)) + 1
    real = any(p_["real_world"] for p_ in provenance)
    metrics = {
        "accuracy": round(float(accuracy_score(y_te, pred)), 4),
        "macro_f1": round(float(np.mean(f1)), 4),
        "false_positive_rate": round(fpr, 4), "false_negative_rate": round(fnr, 4),
        "per_class": per_class,
        "confusion_matrix": {"labels": CLASSES, "matrix": confusion_matrix(y_te, pred, labels=labels).tolist()},
        "calibration_ece": round(expected_calibration_error(proba, y_te), 4),
        "isolation_forest": {"flag_rate_on_normal": round(float(np.mean(iso_flag[~att_true])), 4),
                             "flag_rate_on_attacks": round(float(np.mean(iso_flag[att_true])), 4)},
        "split": {"method": "campaign-grouped holdout", "test_fraction": TEST_FRACTION,
                  "train_rows": int(tr.sum()), "test_rows": int(te.sum()),
                  "train_campaigns": int(df.loc[tr, "campaign"].nunique()), "test_campaigns": int(df.loc[te, "campaign"].nunique())},
        "model_version": f"v1.{n}", "train_runs": n, "trained_at": datetime.now(timezone.utc).isoformat(),
        "samples": int(len(df)), "data_source": source, "data_provenance": provenance,
        "features": FEATURE_NAMES, "feature_schema_version": FEATURE_SCHEMA_VERSION, "classes": CLASSES,
        "metrics_note": ("holdout of SYNTHETIC campaigns only: not evidence of real-world accuracy" if not real
                         else "holdout split by campaign; includes real-world labelled data"),
    }
    _atomic_dump(iso, MODEL_DIR / "isolation_forest.joblib")
    xgb.save_model(str(MODEL_DIR / "xgboost.ubj"))
    (MODEL_DIR / "classes.json").write_text(json.dumps(CLASSES))
    mpath.write_text(json.dumps(metrics, indent=2))
    manifest = {
        "model_version": metrics["model_version"], "trained_at": metrics["trained_at"],
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "features": FEATURE_NAMES, "classes": CLASSES,
        "artifacts": {a: _sha256_bytes((MODEL_DIR / a).read_bytes()) for a in ARTIFACTS},
        "environment": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                        "xgboost": xgboost.__version__, "numpy": np.__version__, "pandas": pd.__version__},
        "params": {"xgboost": xgb.get_params(), "isolation_forest": iso.get_params(), "seed": SEED},
        "data_provenance": provenance,
        "reproduce": "python -m app.ml.train_models   (add --csv FILE --dataset NAME for external data)",
    }
    (MODEL_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str))
    log.info("trained %s: acc=%.3f macroF1=%.3f fpr=%.3f fnr=%.3f ece=%.3f source=%s", metrics["model_version"],
             metrics["accuracy"], metrics["macro_f1"], fpr, fnr, metrics["calibration_ece"], source)
    return metrics


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv"); ap.add_argument("--dataset", default="external_csv")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    out = train_and_save(csv_path=a.csv, csv_dataset_name=a.dataset)
    print(json.dumps({k: out[k] for k in ("model_version", "accuracy", "macro_f1", "false_positive_rate",
                                           "false_negative_rate", "calibration_ece", "data_source", "metrics_note")}, indent=2))
