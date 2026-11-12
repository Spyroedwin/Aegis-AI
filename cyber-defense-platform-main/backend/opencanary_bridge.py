"""Tail OpenCanary's JSON log and forward events to POST /v1/honeypot/events.

  export AEGIS_BASE=http://localhost:8000 HONEYPOT_TOKEN=<same value as the backend>
  export CANARY_LOG=/var/tmp/opencanary.log
  python opencanary_bridge.py
"""
import json
import os
import sys
import time
from collections import deque

import httpx

LOG = os.getenv("CANARY_LOG", "/var/tmp/opencanary.log")
URL = os.getenv("AEGIS_BASE", "http://localhost:8000").rstrip("/") + "/v1/honeypot/events"
TOKEN = os.getenv("HONEYPOT_TOKEN", "")


def main():
    if not TOKEN:
        sys.exit("[canary-bridge] set HONEYPOT_TOKEN")
    while not os.path.exists(LOG):
        print(f"[canary-bridge] waiting for {LOG}", flush=True); time.sleep(2)
    f = open(LOG); f.seek(0, 2); ino = os.fstat(f.fileno()).st_ino
    pending, client = deque(maxlen=2000), httpx.Client(timeout=10)
    while True:
        while pending:
            try:
                r = client.post(URL, json=pending[0], headers={"X-Honeypot-Token": TOKEN})
            except httpx.HTTPError:
                time.sleep(2); break
            if r.status_code == 401:
                sys.exit("[canary-bridge] token rejected")
            pending.popleft()
        line = f.readline()
        if not line:
            try:
                if os.stat(LOG).st_ino != ino or os.path.getsize(LOG) < f.tell():
                    f.close(); f = open(LOG); ino = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                pass
            time.sleep(0.3); continue
        try:
            pending.append(json.loads(line))
        except ValueError:
            continue


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
