"""
suricata_bridge.py - tail Suricata's eve.json and forward alerts to the Aegis API.

Configuration is entirely via environment variables (no credentials in code):

  AEGIS_BASE        API root, default http://localhost:8000
                    (WSL -> Windows host:  export AEGIS_BASE=http://$(ip route | awk '/default/{print $3}'):8000)
  AEGIS_ADMIN_USER  account with role admin or analyst   (REQUIRED)
  AEGIS_ADMIN_PASS  its password                         (REQUIRED)
  EVE_LOG           path to eve.json, default /var/log/suricata/eve.json
  BRIDGE_REPLAY     "true" to read the file from the start instead of the end
  BRIDGE_DEDUP_SECONDS  suppress identical (signature,src,dst) alerts, default 5

Behaviour: survives log rotation/truncation, retries failed POSTs with backoff
(alerts are buffered, never dropped on a network blip) and re-logs-in on 401.
"""
import json
import os
import re
import sys
import time
from collections import OrderedDict, deque

import httpx

EVE_LOG = os.getenv("EVE_LOG", "/var/log/suricata/eve.json")
API_BASE = os.getenv("AEGIS_BASE", "http://localhost:8000").rstrip("/") + "/v1"
USERNAME = os.getenv("AEGIS_ADMIN_USER", "")
PASSWORD = os.getenv("AEGIS_ADMIN_PASS", "")
REPLAY = os.getenv("BRIDGE_REPLAY", "false").lower() == "true"
DEDUP_S = float(os.getenv("BRIDGE_DEDUP_SECONDS", "5"))
MAX_BUFFER = 5000

# Emit the backend's canonical alert types (brute_force / port_scan, not bruteforce / scan).
SEVERITY_MAP = {1: "critical", 2: "high", 3: "medium", 4: "low", 5: "low"}
SIGNATURE_TYPE_MAP = [
    ("ET SCAN", "port_scan"), ("GPL SCAN", "port_scan"), ("ET WEB", "port_scan"),
    ("ET DOS", "dos"), ("ET DROP", "dos"),
    ("ET BRUTE", "brute_force"), ("ET SSH", "brute_force"), ("ET FTP", "brute_force"),
    ("ET MALWARE", "malware"), ("ET TROJAN", "malware"), ("ET EXPLOIT", "malware"), ("GPL ATTACK", "malware"),
    ("ET C&C", "c2"), ("ET C2", "c2"), ("ET CNC", "c2"),
    ("ET POLICY", "anomaly"), ("ET INFO", "anomaly"), ("ET SMTP", "anomaly"),
    ("SURICATA", "anomaly"),
]
MITRE_FALLBACK = {"port_scan": "TA0043", "brute_force": "TA0006", "dos": "TA0040", "malware": "TA0002",
                  "c2": "TA0011", "insider": "TA0008", "honeypot": "TA0001", "anomaly": "TA0001"}


def map_type(signature: str) -> str:
    up = (signature or "").upper()
    return next((t for prefix, t in SIGNATURE_TYPE_MAP if prefix in up), "anomaly")


def to_int_sev(v) -> int:
    try:
        return min(5, max(1, int(v)))
    except (TypeError, ValueError):
        return 3


def extract_mitre(alert: dict, alert_type: str) -> str:
    ids = (alert.get("metadata") or {}).get("mitre_tactic_id") or []
    return ids[0] if ids else MITRE_FALLBACK.get(alert_type, "TA0001")


def _iso(ts):
    """Suricata writes 2026-11-10T03:46:39.753714+0000; normalise so the API stores real event time."""
    if not ts:
        return None
    return re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts)


def build_payload(evt: dict, raw: str) -> dict:
    a = evt.get("alert", {})
    sig = a.get("signature", "")
    t = map_type(sig)
    sev = to_int_sev(a.get("severity"))
    return {
        "severity": SEVERITY_MAP[sev], "type": t,
        "src_ip": evt.get("src_ip", "0.0.0.0"), "dst_ip": evt.get("dest_ip", "0.0.0.0"),
        "src_port": evt.get("src_port"), "dst_port": evt.get("dest_port"),
        "confidence": round(max(0.1, 1.0 - (sev - 1) * 0.2), 2),
        "mitre_tactic": extract_mitre(a, t),
        "description": sig[:255] or None, "raw_log": raw[:1000],
        "proto": (evt.get("proto") or "").lower() or None,
        "signature_id": a.get("signature_id"),
        "event_time": _iso(evt.get("timestamp")),
    }


class Api:
    def __init__(self):
        self.client = httpx.Client(timeout=10)
        self.token = None

    def login(self):
        delay = 2
        while True:
            try:
                r = self.client.post(f"{API_BASE}/auth/login", json={"username": USERNAME, "password": PASSWORD})
                if r.status_code == 200:
                    self.token = r.json()["token"]
                    print(f"[bridge] logged in as {USERNAME}", flush=True)
                    return
                if r.status_code in (401, 403):
                    sys.exit(f"[bridge] login rejected ({r.status_code}) - check AEGIS_ADMIN_USER/PASS")
                print(f"[bridge] login failed {r.status_code}: {r.text[:120]}", flush=True)
            except httpx.HTTPError as e:
                print(f"[bridge] backend unreachable at {API_BASE}: {e}", flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 30)

    def post(self, payload: dict) -> str:
        """Returns 'ok' | 'retry' | 'drop'."""
        try:
            r = self.client.post(f"{API_BASE}/alerts", json=payload,
                                 headers={"Authorization": f"Bearer {self.token}"})
        except httpx.HTTPError:
            return "retry"
        if r.status_code in (200, 201):
            return "ok"
        if r.status_code == 401:
            self.login()
            return "retry"
        if r.status_code == 403:
            sys.exit("[bridge] 403: the bridge account needs role admin or analyst")
        if r.status_code >= 500:
            return "retry"
        print(f"[bridge] dropping alert, API said {r.status_code}: {r.text[:120]}", flush=True)
        return "drop"


def open_log():
    while not os.path.exists(EVE_LOG):
        print(f"[bridge] waiting for {EVE_LOG} ...", flush=True)
        time.sleep(2)
    f = open(EVE_LOG, "r")
    if not REPLAY:
        f.seek(0, 2)
    return f, os.fstat(f.fileno()).st_ino


def main():
    if not USERNAME or not PASSWORD:
        sys.exit("[bridge] set AEGIS_ADMIN_USER and AEGIS_ADMIN_PASS (role admin or analyst)")
    print(f"[bridge] eve={EVE_LOG} api={API_BASE} user={USERNAME}", flush=True)
    api = Api()
    api.login()
    f, ino = open_log()
    pending: deque = deque(maxlen=MAX_BUFFER)
    recent: OrderedDict = OrderedDict()
    sent = skipped = 0

    while True:
        # drain the retry buffer first, preserving order
        while pending:
            res = api.post(pending[0])
            if res == "retry":
                time.sleep(2)
                break
            pending.popleft()
            sent += res == "ok"

        line = f.readline()
        if not line:
            try:  # rotated or truncated?
                if os.stat(EVE_LOG).st_ino != ino or os.path.getsize(EVE_LOG) < f.tell():
                    print("[bridge] log rotated, reopening", flush=True)
                    f.close()
                    f = open(EVE_LOG, "r")
                    ino = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                pass
            time.sleep(0.3)
            continue
        line = line.strip()
        if not line:
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if evt.get("event_type") != "alert":
            skipped += 1
            continue

        key = (evt.get("alert", {}).get("signature"), evt.get("src_ip"), evt.get("dest_ip"))
        now = time.monotonic()
        if now - recent.get(key, -1e9) < DEDUP_S:
            continue
        recent[key] = now
        recent.move_to_end(key)
        while len(recent) > 2000:
            recent.popitem(last=False)

        payload = build_payload(evt, line)
        print(f"[bridge] {payload['severity']:8} {payload['type']:12} {payload['src_ip']} -> "
              f"{payload['dst_ip']}:{payload['dst_port']} | {payload['description'] or ''}"[:160], flush=True)
        res = api.post(payload)
        if res == "retry":
            pending.append(payload)
        elif res == "ok":
            sent += 1
            if sent % 25 == 0:
                print(f"[bridge] forwarded {sent}, skipped {skipped} non-alert events, buffered {len(pending)}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[bridge] stopped")
