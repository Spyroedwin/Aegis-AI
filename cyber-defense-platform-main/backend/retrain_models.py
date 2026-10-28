"""
Run this once to re-save the ML models with your current sklearn/XGBoost versions,
eliminating the InconsistentVersionWarning on every startup.

Usage (from backend root, with venv active):
    python retrain_models.py
"""
import pickle, joblib, warnings
warnings.filterwarnings("ignore")

import sklearn
import xgboost as xgb

print(f"sklearn {sklearn.__version__}  |  xgboost {xgb.__version__}")

# ── Isolation Forest ────────────────────────────────────────────────────────
with open("app/ml/models/isolation_forest.pkl", "rb") as f:
    iso = pickle.load(f)
with open("app/ml/models/isolation_forest.pkl", "wb") as f:
    pickle.dump(iso, f)
print("✅ isolation_forest.pkl re-saved")

# ── XGBoost ─────────────────────────────────────────────────────────────────
with open("app/ml/models/xgboost.pkl", "rb") as f:
    xgb_model = pickle.load(f)
# Save in the native XGBoost format (no more pickle version drift)
xgb_model.save_model("app/ml/models/xgboost.ubj")
with open("app/ml/models/xgboost.pkl", "wb") as f:
    pickle.dump(xgb_model, f)
print("✅ xgboost.pkl re-saved  |  xgboost.ubj written (use this going forward)")

# ── Label encoders ──────────────────────────────────────────────────────────
with open("app/ml/models/label_encoders.pkl", "rb") as f:
    enc = pickle.load(f)
with open("app/ml/models/label_encoders.pkl", "wb") as f:
    pickle.dump(enc, f)
print("✅ label_encoders.pkl re-saved")

print("\nRestart uvicorn — warnings should be gone.")