"""
suricata_bridge.py
==================
Tails Suricata's eve.json and forwards every alert event to the
CyberDefense FastAPI backend at POST /v1/alerts.

Usage (inside WSL2 Ubuntu-Suricata):
    cd /mnt/f/PROJECTS/cyber-defense-platform/backend
    pip install httpx --break-system-packages   # only needed once
    python3 suricata_bridge.py

Requirements:
    - Backend running at http://localhost:8000
    - Suricata writing eve.json to /mnt/f/DevTools/Suricata_from_WSL/eve.json
    - An admin user already registered (script logs in automatically)
"""

import json
import os
import time
import httpx

# ── CONFIG ────────────────────────────────────────────────────────────────────

EVE_LOG  = os.getenv("AEGIS_EVE_LOG", "/var/log/suricata/eve.json")
API_BASE = os.getenv("AEGIS_BASE", "http://172.19.224.1:8000") + "/v1"
USERNAME = os.getenv("AEGIS_ADMIN_USER", "admin")
PASSWORD = os.getenv("AEGIS_ADMIN_PASS", "admin123")

# How long to wait between retries when backend is down
RETRY_DELAY = 5

# ── MAPPINGS ──────────────────────────────────────────────────────────────────

# Suricata severity: 1=critical 2=high 3=medium 4=low 5=low
SEVERITY_MAP = {
    "1": "critical",
    "2": "high",
    "3": "medium",
    "4": "low",
    "5": "low",
}

# Match Suricata signature prefixes → backend alert type enum
# Backend accepts: dos, bruteforce, scan, c2, malware, insider, honeypot, anomaly
SIGNATURE_TYPE_MAP = [
    ("ET SCAN",          "scan"),
    ("ET DOS",           "dos"),
    ("ET BRUTE",         "bruteforce"),
    ("ET MALWARE",       "malware"),
    ("ET TROJAN",        "malware"),
    ("ET C&C",           "c2"),
    ("ET C2",            "c2"),
    ("ET EXPLOIT",       "malware"),
    ("ET POLICY",        "anomaly"),
    ("ET INFO",          "anomaly"),
    ("ET WEB",           "scan"),
    ("ET SSH",           "bruteforce"),
    ("ET FTP",           "bruteforce"),
    ("ET SMTP",          "anomaly"),
    ("GPL ATTACK",       "malware"),
    ("GPL SCAN",         "scan"),
    ("SURICATA STREAM",  "anomaly"),
    ("SURICATA HTTP",    "anomaly"),
    ("SURICATA TLS",     "anomaly"),
    ("SURICATA DNS",     "anomaly"),
]

# Suricata MITRE metadata → tactic ID fallback map by alert type
MITRE_FALLBACK = {
    "scan":        "TA0043",   # Reconnaissance
    "bruteforce":  "TA0006",   # Credential Access
    "dos":         "TA0040",   # Impact
    "malware":     "TA0002",   # Execution
    "c2":          "TA0011",   # Command and Control
    "insider":     "TA0008",   # Lateral Movement
    "honeypot":    "TA0001",   # Initial Access
    "anomaly":     "TA0001",   # Initial Access
}


def map_type(signature: str) -> str:
    sig_upper = signature.upper()
    for prefix, alert_type in SIGNATURE_TYPE_MAP:
        if prefix in sig_upper:
            return alert_type
    return "anomaly"


def map_severity(suricata_severity) -> str:
    return SEVERITY_MAP.get(str(suricata_severity), "medium")


def extract_mitre(alert_meta: dict, alert_type: str) -> str:
    """Pull MITRE tactic from Suricata metadata if present, else use fallback."""
    metadata = alert_meta.get("metadata", {})
    # Suricata ET rules sometimes embed mitre_tactic_id in metadata
    tactic_ids = metadata.get("mitre_tactic_id", [])
    if tactic_ids:
        return tactic_ids[0]
    affected_product = metadata.get("affected_product", [])
    _ = affected_product  # not used but logged
    return MITRE_FALLBACK.get(alert_type, "TA0001")


# ── AUTH ──────────────────────────────────────────────────────────────────────

def login() -> str:
    """Log in and return JWT token. Retries until backend is up."""
    while True:
        try:
            r = httpx.post(
                f"{API_BASE}/auth/login",
                json={"username": USERNAME, "password": PASSWORD},
                timeout=10,
            )
            if r.status_code == 200:
                token = r.json()["token"]
                print(f"✅ Logged in as {USERNAME}")
                return token
            else:
                print(f"⚠️  Login failed ({r.status_code}): {r.text}")
        except Exception as e:
            print(f"⚠️  Backend not reachable: {e}")
        print(f"   Retrying in {RETRY_DELAY}s...")
        time.sleep(RETRY_DELAY)


# ── MAIN LOOP ─────────────────────────────────────────────────────────────────

def post_alert(payload: dict, headers: dict, token_holder: list) -> bool:
    """POST alert to backend. Returns False if auth expired (triggers re-login)."""
    try:
        r = httpx.post(
            f"{API_BASE}/alerts",
            json=payload,
            headers=headers,
            timeout=10,
        )
        if r.status_code in (200, 201):
            return True
        elif r.status_code == 401:
            print("🔄 Token expired, re-logging in...")
            return False
        else:
            print(f"⚠️  Alert POST failed ({r.status_code}): {r.text[:120]}")
            return True  # don't re-login for other errors
    except Exception as e:
        print(f"⚠️  Network error posting alert: {e}")
        return True  # connection issue, not an auth issue


def wait_for_eve_log():
    """Block until eve.json exists."""
    while not os.path.exists(EVE_LOG):
        print(f"⏳ Waiting for Suricata to create {EVE_LOG} ...")
        time.sleep(2)
    print(f"📂 Found {EVE_LOG}")


def tail_and_forward():
    token = login()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type":  "application/json",
    }

    wait_for_eve_log()

    forwarded = 0
    skipped   = 0

    with open(EVE_LOG, "r") as f:
        # Jump to end — don't replay old alerts
        f.seek(0, 2)
        print("👁️  Watching eve.json for new Suricata alerts...\n")

        while True:
            line = f.readline()

            if not line:
                time.sleep(0.3)
                continue

            line = line.strip()
            if not line:
                continue

            # ── Parse JSON ────────────────────────────────────────────────────
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Only forward alert events
            if evt.get("event_type") != "alert":
                skipped += 1
                continue

            alert_data = evt.get("alert", {})
            signature  = alert_data.get("signature", "")
            alert_type = map_type(signature)
            severity   = map_severity(alert_data.get("severity", 3))
            mitre      = extract_mitre(alert_data, alert_type)

            # Build confidence from Suricata severity (1=highest → 1.0)
            raw_sev    = int(alert_data.get("severity", 3))
            confidence = round(max(0.1, 1.0 - ((raw_sev - 1) * 0.2)), 2)

            payload = {
                "severity":    severity,
                "type":        alert_type,
                "src_ip":      evt.get("src_ip",   "0.0.0.0"),
                "dst_ip":      evt.get("dest_ip",  "0.0.0.0"),
                "src_port":    evt.get("src_port"),
                "dst_port":    evt.get("dest_port"),
                "confidence":  confidence,
                "mitre_tactic": mitre,
                "description": signature[:255] if signature else None,
                "raw_log":     line[:1000],
            }

            print(
                f"🚨 [{severity.upper():8}] {alert_type:12} "
                f"{payload['src_ip']}:{payload['src_port']} → "
                f"{payload['dst_ip']}:{payload['dst_port']} | "
                f"{signature[:60]}"
            )

            # ── POST to backend ───────────────────────────────────────────────
            success = post_alert(payload, headers, [token])

            if not success:
                # Token expired — re-login and retry once
                token = login()
                headers["Authorization"] = f"Bearer {token}"
                post_alert(payload, headers, [token])

            forwarded += 1
            if forwarded % 10 == 0:
                print(f"   📊 Forwarded {forwarded} alerts, skipped {skipped} non-alert events")


# ── ENTRY POINT ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  AEGIS Suricata Bridge")
    print(f"  EVE log : {EVE_LOG}")
    print(f"  Backend : {API_BASE}")
    print(f"  User    : {USERNAME}")
    print("=" * 60)

    while True:
        try:
            tail_and_forward()
        except KeyboardInterrupt:
            print("\n👋 Bridge stopped.")
            break
        except Exception as e:
            print(f"💥 Unexpected error: {e}")
            print(f"   Restarting in {RETRY_DELAY}s...")
            time.sleep(RETRY_DELAY)