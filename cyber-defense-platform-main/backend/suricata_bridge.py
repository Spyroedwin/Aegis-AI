"""
suricata_bridge.py
==================
Tails Suricata's eve.json and forwards every "alert" event to the
AEGIS FastAPI backend at POST /v1/alerts.

Usage (inside the WSL2 distro running Suricata):
    cd /path/to/backend
    pip install httpx --break-system-packages   # only needed once
    python3 suricata_bridge.py

Env vars (all optional):
    AEGIS_EVE_LOG       Path to eve.json. If unset, auto-detects common
                        locations (see CANDIDATE_EVE_PATHS below).
    AEGIS_BASE          Backend base URL, e.g. http://172.19.224.1:8000
    AEGIS_ADMIN_USER    default: admin
    AEGIS_ADMIN_PASS    default: admin123
    AEGIS_RATE_LIMIT    max alerts forwarded per second (default: 20,
                        protects the backend from a single SYN-flood
                        burst becoming thousands of individual POSTs)
    AEGIS_HEARTBEAT_SEC how often to print a status line while idle
                        (default: 30)
"""

import glob
import json
import os
import sys
import time
import httpx

# ── CONFIG ──────────────────────────────────────────────────────────────────

CANDIDATE_EVE_PATHS = [
    "/var/log/suricata/eve.json",
    "/var/log/suricata/eve.json.1",
    "/usr/local/var/log/suricata/eve.json",
]
EVE_LOG  = os.getenv("AEGIS_EVE_LOG")  # resolved in resolve_eve_log() if unset
API_BASE = os.getenv("AEGIS_BASE", "http://172.19.224.1:8000") + "/v1"
USERNAME = os.getenv("AEGIS_ADMIN_USER", "admin")
PASSWORD = os.getenv("AEGIS_ADMIN_PASS", "admin123")

RATE_LIMIT      = int(os.getenv("AEGIS_RATE_LIMIT", "20"))
HEARTBEAT_SEC   = int(os.getenv("AEGIS_HEARTBEAT_SEC", "30"))
RETRY_DELAY     = 5     # seconds between backend-down retries
POST_TIMEOUT    = 10
MAX_POST_RETRIES = 3

# ── MAPPINGS ──────────────────────────────────────────────────────────────────
# NOTE: these values follow the Alert.type enum in document/openapi.yaml
# (dos, bruteforce, scan, c2, malware, insider, honeypot, anomaly) -- this is
# a DIFFERENT naming convention from the ML/decision-engine's internal
# attack_type (port_scan, brute_force, ...). That's intentional, not a bug:
# the backend's predictor re-classifies every alert independently for risk
# scoring; alert.type here only has to match the API contract.

SEVERITY_MAP = {"1": "critical", "2": "high", "3": "medium", "4": "low", "5": "low"}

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

MITRE_FALLBACK = {
    "scan": "TA0043", "bruteforce": "TA0006", "dos": "TA0040",
    "malware": "TA0002", "c2": "TA0011", "insider": "TA0008",
    "honeypot": "TA0001", "anomaly": "TA0001",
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
    metadata = alert_meta.get("metadata", {})
    tactic_ids = metadata.get("mitre_tactic_id", [])
    if tactic_ids:
        return tactic_ids[0]
    return MITRE_FALLBACK.get(alert_type, "TA0001")


# ── EVE LOG DISCOVERY ───────────────────────────────────────────────────────

def resolve_eve_log() -> str:
    """Pick the eve.json path to tail. AEGIS_EVE_LOG wins if set; otherwise
    probe known default locations so the bridge doesn't silently sit idle
    because the path is wrong."""
    if EVE_LOG:
        return EVE_LOG
    for p in CANDIDATE_EVE_PATHS:
        if os.path.exists(p):
            return p
    return CANDIDATE_EVE_PATHS[0]  # fall back to the most common default


def wait_for_eve_log(path: str):
    printed = False
    while not os.path.exists(path):
        if not printed:
            print(f"Waiting for Suricata to create {path} ...")
            print("  If this never appears, check: suricata is actually running "
                  "(pgrep -a suricata), and -c points at a suricata.yaml whose "
                  "default-log-dir / eve-log.filename matches this path.")
            printed = True
        time.sleep(2)
    print(f"Found {path}")


# ── AUTH ──────────────────────────────────────────────────────────────────────

def login() -> str:
    """Log in and return a JWT. Retries until the backend responds, but fails
    fast (and loudly) on bad credentials instead of looping forever."""
    while True:
        try:
            r = httpx.post(
                f"{API_BASE}/auth/login",
                json={"username": USERNAME, "password": PASSWORD},
                timeout=10,
            )
            if r.status_code == 200:
                print(f"Logged in as {USERNAME}")
                return r.json()["token"]
            if r.status_code == 401:
                print(f"FATAL: login rejected (401) for user '{USERNAME}'. "
                      f"Check AEGIS_ADMIN_USER/AEGIS_ADMIN_PASS, or that this "
                      f"user exists (run seed_users.py).")
                sys.exit(1)
            print(f"Login failed ({r.status_code}): {r.text[:200]}")
        except httpx.RequestError as e:
            print(f"Backend not reachable at {API_BASE}: {e}")
        print(f"   Retrying in {RETRY_DELAY}s...")
        time.sleep(RETRY_DELAY)


# ── POSTING ──────────────────────────────────────────────────────────────────

def post_alert(payload: dict, headers: dict) -> str:
    """Returns 'ok', 'reauth', or 'retry'."""
    for attempt in range(1, MAX_POST_RETRIES + 1):
        try:
            r = httpx.post(f"{API_BASE}/alerts", json=payload, headers=headers, timeout=POST_TIMEOUT)
            if r.status_code in (200, 201):
                return "ok"
            if r.status_code == 401:
                return "reauth"
            print(f"Alert POST failed ({r.status_code}): {r.text[:200]}")
            return "retry"
        except httpx.RequestError as e:
            print(f"Network error posting alert (attempt {attempt}/{MAX_POST_RETRIES}): {e}")
            time.sleep(min(2 * attempt, RETRY_DELAY))
    return "retry"


# ── MAIN LOOP ────────────────────────────────────────────────────────────────

class RateLimiter:
    """Simple per-second token counter. Prevents one SYN-flood burst from
    becoming thousands of sequential HTTP POSTs to the backend."""
    def __init__(self, per_second: int):
        self.per_second = per_second
        self.window_start = time.time()
        self.count = 0
        self.dropped_in_window = 0
        self.total_dropped = 0

    def allow(self) -> bool:
        now = time.time()
        if now - self.window_start >= 1.0:
            if self.dropped_in_window:
                print(f"   Rate limit: dropped {self.dropped_in_window} alert(s) this second "
                      f"(cap={self.per_second}/s, total dropped={self.total_dropped})")
            self.window_start = now
            self.count = 0
            self.dropped_in_window = 0
        if self.count >= self.per_second:
            self.dropped_in_window += 1
            self.total_dropped += 1
            return False
        self.count += 1
        return True


def tail_and_forward():
    path = resolve_eve_log()
    wait_for_eve_log(path)

    token = login()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    limiter = RateLimiter(RATE_LIMIT)

    forwarded = 0
    dropped_schema = 0
    event_type_counts = {}
    last_heartbeat = time.time()
    inode = os.stat(path).st_ino

    with open(path, "r") as f:
        f.seek(0, 2)  # start at end — don't replay history on every restart
        print(f"Watching {path} for new Suricata alerts (rate limit {RATE_LIMIT}/s)...\n")

        while True:
            line = f.readline()

            if not line:
                # Detect log rotation / truncation (Suricata restart, logrotate)
                try:
                    cur_inode = os.stat(path).st_ino
                    cur_size = os.fstat(f.fileno()).st_size
                    if cur_inode != inode or f.tell() > cur_size:
                        print("Detected eve.json rotation/truncation, reopening...")
                        f.close()
                        f = open(path, "r")
                        inode = os.stat(path).st_ino
                        f.seek(0, 0)
                except FileNotFoundError:
                    pass

                if time.time() - last_heartbeat >= HEARTBEAT_SEC:
                    summary = ", ".join(f"{k}={v}" for k, v in sorted(event_type_counts.items())) or "no events yet"
                    print(f"[heartbeat] forwarded={forwarded} schema_dropped={dropped_schema} "
                          f"| event types seen: {summary}")
                    if forwarded == 0 and event_type_counts and "alert" not in event_type_counts:
                        print("   NOTE: Suricata is logging events but none are type=\"alert\". "
                              "This usually means the loaded ruleset has no rule matching this "
                              "traffic (e.g. default rules often won't flag a raw nmap/hping3 scan "
                              "without a custom threshold rule). This is a rules problem, not a "
                              "bridge problem.")
                    last_heartbeat = time.time()
                time.sleep(0.3)
                continue

            line = line.strip()
            if not line:
                continue

            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue

            etype = evt.get("event_type", "?")
            event_type_counts[etype] = event_type_counts.get(etype, 0) + 1

            if etype != "alert":
                continue

            alert_data = evt.get("alert", {})
            signature  = alert_data.get("signature", "")
            alert_type = map_type(signature)
            severity   = map_severity(alert_data.get("severity", 3))
            mitre      = extract_mitre(alert_data, alert_type)

            raw_sev    = int(alert_data.get("severity", 3))
            confidence = round(max(0.1, 1.0 - ((raw_sev - 1) * 0.2)), 2)

            src_ip = evt.get("src_ip")
            dst_ip = evt.get("dest_ip")
            if not src_ip or not dst_ip:
                dropped_schema += 1
                continue  # src_ip/dst_ip are required by the backend schema

            payload = {
                "severity": severity,
                "type": alert_type,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": evt.get("src_port"),
                "dst_port": evt.get("dest_port"),
                "confidence": confidence,
                "mitre_tactic": mitre,
                "description": signature[:255] if signature else None,
                "raw_log": line[:1000],
            }

            if not limiter.allow():
                continue

            print(f"[{severity.upper():8}] {alert_type:11} "
                  f"{payload['src_ip']}:{payload['src_port']} -> "
                  f"{payload['dst_ip']}:{payload['dst_port']} | {signature[:60]}")

            result = post_alert(payload, headers)
            if result == "reauth":
                print("Token expired, re-logging in...")
                token = login()
                headers["Authorization"] = f"Bearer {token}"
                result = post_alert(payload, headers)

            if result == "ok":
                forwarded += 1
                if forwarded % 10 == 0:
                    print(f"   Forwarded {forwarded} alerts so far "
                          f"(schema_dropped={dropped_schema}, rate_dropped={limiter.total_dropped})")


# ── ENTRY POINT ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  AEGIS Suricata Bridge")
    print(f"  EVE log : {resolve_eve_log()}" + ("" if EVE_LOG else "  (auto-detected -- set AEGIS_EVE_LOG to override)"))
    print(f"  Backend : {API_BASE}")
    print(f"  User    : {USERNAME}")
    print(f"  Rate cap: {RATE_LIMIT}/s")
    print("=" * 60)

    while True:
        try:
            tail_and_forward()
        except KeyboardInterrupt:
            print("\nBridge stopped.")
            break
        except Exception as e:
            print(f"Unexpected error: {e}. Restarting in {RETRY_DELAY}s...")
            time.sleep(RETRY_DELAY)
