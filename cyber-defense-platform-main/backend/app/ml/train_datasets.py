import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from xgboost import XGBClassifier
import pickle
import os

os.makedirs("app/ml/models", exist_ok=True)
DATASET_DIR = "app/ml/datasets"

def load_nsl_kdd():
    print("📂 Loading NSL-KDD...")
    cols = [
        "duration","protocol_type","service","flag","src_bytes","dst_bytes",
        "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
        "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
        "num_shells","num_access_files","num_outbound_cmds","is_host_login",
        "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
        "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
        "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
        "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
        "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
    ]
    df = pd.read_csv(f"{DATASET_DIR}/nsl_kdd_train.csv", names=cols, header=None)
    label_map = {
        "normal": "normal",
        "neptune": "dos", "back": "dos", "land": "dos", "pod": "dos",
        "smurf": "dos", "teardrop": "dos", "mailbomb": "dos",
        "apache2": "dos", "processtable": "dos", "udpstorm": "dos",
        "ipsweep": "port_scan", "nmap": "port_scan", "portsweep": "port_scan",
        "satan": "port_scan", "mscan": "port_scan", "saint": "port_scan",
        "guess_passwd": "brute_force", "ftp_write": "brute_force",
        "imap": "brute_force", "phf": "brute_force", "multihop": "brute_force",
        "warezmaster": "brute_force", "warezclient": "brute_force",
        "spy": "insider", "snmpgetattack": "insider",
        "buffer_overflow": "malware", "loadmodule": "malware",
        "perl": "malware", "rootkit": "malware", "xterm": "malware",
        "ps": "malware", "sqlattack": "malware", "httptunnel": "c2",
        "named": "c2", "sendmail": "c2", "snmpguess": "c2",
        "worm": "malware", "xlock": "insider", "xsnoop": "insider",
    }
    df["attack_type"] = df["label"].str.lower().map(label_map).fillna("normal")
    numeric_cols = ["duration","src_bytes","dst_bytes","count","srv_count",
                    "serror_rate","rerror_rate","same_srv_rate","dst_host_count",
                    "dst_host_srv_count"]
    df = df[numeric_cols + ["attack_type"]].dropna()
    print(f"✅ NSL-KDD: {len(df)} rows | {df['attack_type'].value_counts().to_dict()}")
    return df, numeric_cols


def load_unsw():
    print("📂 Loading UNSW-NB15...")
    try:
        df = pd.read_parquet(f"{DATASET_DIR}/UNSW_NB15_training-set.parquet")
    except Exception as e:
        print(f"⚠️ UNSW parquet not found, skipping: {e}")
        return None, []
    label_map = {
        "Normal": "normal", "Fuzzers": "malware", "Analysis": "port_scan",
        "Backdoors": "c2", "DoS": "dos", "Exploits": "malware",
        "Generic": "malware", "Reconnaissance": "port_scan",
        "Shellcode": "malware", "Worms": "malware"
    }
    label_col = "attack_cat" if "attack_cat" in df.columns else "label"
    df["attack_type"] = df[label_col].astype(str).map(label_map).fillna("normal")
    numeric_cols = [c for c in ["dur","spkts","dpkts","sbytes","dbytes",
                                "rate","sttl","dttl","sload","dload",
                                "sloss","dloss","sinpkt","dinpkt"] if c in df.columns]
    df = df[numeric_cols + ["attack_type"]].dropna()
    print(f"✅ UNSW-NB15: {len(df)} rows | {df['attack_type'].value_counts().to_dict()}")
    return df, numeric_cols


def load_toniot():
    print("📂 Loading TON-IoT...")
    try:
        df = pd.read_csv(f"{DATASET_DIR}/ton-iot.csv")
    except Exception as e:
        print(f"⚠️ TON-IoT not found, skipping: {e}")
        return None, []
    label_col = "type" if "type" in df.columns else "label"
    type_map = {
        "normal": "normal", "scanning": "port_scan", "dos": "dos",
        "ddos": "dos", "ransomware": "malware", "backdoor": "c2",
        "injection": "malware", "mitm": "insider", "xss": "malware",
        "password": "brute_force", "0": "normal", "1": "malware"
    }
    df["attack_type"] = df[label_col].astype(str).str.lower().map(type_map).fillna("normal")
    numeric_cols = [c for c in ["src_port","dst_port","duration","src_bytes",
                                "dst_bytes","src_pkts","dst_pkts"] if c in df.columns]
    df = df[numeric_cols + ["attack_type"]].dropna()
    print(f"✅ TON-IoT: {len(df)} rows | {df['attack_type'].value_counts().to_dict()}")
    return df, numeric_cols


def normalize_and_combine(datasets):
    combined = []
    for df, cols in datasets:
        if df is None or len(df) == 0:
            continue
        keep = [c for c in cols if c in df.columns] + ["attack_type"]
        sub = df[keep].copy().reset_index(drop=True)
        sub = sub.loc[:, ~sub.columns.duplicated()]
        sub = sub.rename(columns={
            "src_bytes": "src_port", "dst_bytes": "dst_port",
            "duration": "confidence", "sbytes": "src_port",
            "dbytes": "dst_port", "dur": "confidence"
        })
        for col in ["src_port", "dst_port", "confidence"]:
            if col not in sub.columns:
                sub[col] = 0
        combined.append(sub[["src_port", "dst_port", "confidence", "attack_type"]].reset_index(drop=True))
    df_all = pd.concat(combined, ignore_index=True)
    df_all = df_all.fillna(0)
    for col in ["src_port", "dst_port", "confidence"]:
        max_val = df_all[col].max()
        if max_val > 0:
            df_all[col] = df_all[col] / max_val
    print(f"\n📊 Combined dataset: {len(df_all)} rows")
    print(f"Attack distribution:\n{df_all['attack_type'].value_counts()}")
    return df_all


def train(df):
    # Upsample any class with fewer than 50 samples so train_test_split
    # doesn't drop entire classes from the training set
    MIN_SAMPLES = 50
    parts = []
    for cls, group in df.groupby("attack_type"):
        if len(group) < MIN_SAMPLES:
            group = group.sample(MIN_SAMPLES, replace=True, random_state=42)
        parts.append(group)
    df = pd.concat(parts, ignore_index=True)

    present_classes = sorted(df["attack_type"].unique())
    class_to_int = {cls: i for i, cls in enumerate(present_classes)}
    int_to_class  = {i: cls for cls, i in class_to_int.items()}
    print(f"Classes: {class_to_int}")

    df["label_enc"] = df["attack_type"].map(class_to_int)
    X = df[["src_port", "dst_port", "confidence"]].values
    y = df["label_enc"].values.astype(int)
    print(f"Unique y values: {np.unique(y)}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train classes: {np.unique(y_train)}, Test classes: {np.unique(y_test)}")

    print("\n🔍 Training Isolation Forest...")
    iso = IsolationForest(n_estimators=200, contamination=0.1, random_state=42)
    iso.fit(X_train)
    print("✅ Isolation Forest trained")

    print("🤖 Training XGBoost...")
    xgb = XGBClassifier(
        n_estimators=200, max_depth=6,
        learning_rate=0.1, random_state=42,
        eval_metric="mlogloss",
        objective="multi:softmax",
        num_class=len(present_classes)
    )
    xgb.fit(X_train, y_train)
    y_pred = xgb.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"✅ XGBoost Accuracy: {accuracy:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=present_classes))

    with open("app/ml/models/isolation_forest.pkl", "wb") as f:
        pickle.dump(iso, f)
    with open("app/ml/models/xgboost.pkl", "wb") as f:
        pickle.dump(xgb, f)
    with open("app/ml/models/label_encoders.pkl", "wb") as f:
        pickle.dump({"class_to_int": class_to_int, "int_to_class": int_to_class, "classes": present_classes}, f)

    print("\n✅ Models saved to app/ml/models/")
    return accuracy


def main():
    nsl_kdd = load_nsl_kdd()
    unsw    = load_unsw()
    toniot  = load_toniot()
    df = normalize_and_combine([nsl_kdd, unsw, toniot])
    accuracy = train(df)
    if accuracy >= 0.85:
        print(f"\n🎉 Target accuracy achieved: {accuracy:.2%}")
    else:
        print(f"\n⚠️ Accuracy {accuracy:.2%} below 85% target — need more data")

main()