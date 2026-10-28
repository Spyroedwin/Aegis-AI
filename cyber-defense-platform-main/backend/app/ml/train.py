import asyncio
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import pickle
import os
from sqlalchemy import select
from app.db.database import AsyncSessionLocal
from app.models.alert import Alert

# Create models directory
os.makedirs("app/ml/models", exist_ok=True)

async def fetch_alerts():
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(Alert))
        alerts = result.scalars().all()
        return alerts

def prepare_features(alerts):
    data = []
    for a in alerts:
        data.append({
            "src_port":    a.src_port or 0,
            "dst_port":    a.dst_port or 0,
            "confidence":  a.confidence,
            "severity":    a.severity,
            "type":        a.type,
            "mitre_tactic": a.mitre_tactic or "none"
        })
    return pd.DataFrame(data)

def train_models(df):
    # Encode categorical columns
    le_severity = LabelEncoder()
    le_type     = LabelEncoder()
    le_mitre    = LabelEncoder()

    df["severity_enc"] = le_severity.fit_transform(df["severity"])
    df["type_enc"]     = le_type.fit_transform(df["type"])
    df["mitre_enc"]    = le_mitre.fit_transform(df["mitre_tactic"])

    features = ["src_port", "dst_port", "confidence", "severity_enc", "mitre_enc"]
    X = df[features]
    y = df["type_enc"]

    # --- Isolation Forest (anomaly detection) ---
    print("🔍 Training Isolation Forest...")
    iso = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
    iso.fit(X)
    print("✅ Isolation Forest trained")

    # --- XGBoost Classifier ---
    print("🤖 Training XGBoost classifier...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    xgb = XGBClassifier(n_estimators=100, max_depth=4, learning_rate=0.1, random_state=42)
    xgb.fit(X_train, y_train)
    y_pred = xgb.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"✅ XGBoost trained — Accuracy: {accuracy:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=le_type.classes_))

    # Save models
    with open("app/ml/models/isolation_forest.pkl", "wb") as f:
        pickle.dump(iso, f)
    with open("app/ml/models/xgboost.pkl", "wb") as f:
        pickle.dump(xgb, f)
    with open("app/ml/models/label_encoders.pkl", "wb") as f:
        pickle.dump({"severity": le_severity, "type": le_type, "mitre": le_mitre}, f)

    print("\n✅ Models saved to app/ml/models/")
    return accuracy

async def main():
    print("📊 Fetching alerts from database...")
    alerts = await fetch_alerts()
    print(f"✅ Fetched {len(alerts)} alerts")

    df = prepare_features(alerts)
    print(f"✅ Features prepared — shape: {df.shape}")

    accuracy = train_models(df)
    
    if accuracy >= 0.85:
        print(f"\n🎉 Target accuracy achieved: {accuracy:.2%}")
    else:
        print(f"\n⚠️ Accuracy {accuracy:.2%} below 85% target — need more training data")

asyncio.run(main())
