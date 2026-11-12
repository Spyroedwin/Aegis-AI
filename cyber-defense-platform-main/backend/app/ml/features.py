"""Shared feature engineering for training and inference.

Training and prediction MUST go through build_features() so the two can
never drift apart (the previous code trained on one feature set and
predicted on another).
"""
from __future__ import annotations

import re
from typing import Optional

import numpy as np

# Canonical class labels used everywhere (DB, ML, decision engine, frontend). yep small but usefull
CLASSES = ["brute_force", "c2", "dos", "insider", "malware", "normal", "port_scan"]

# Aliases emitted by sensors / older clients -> canonical label. whats done here is done in the decision engine too, but we want to be consistent and not have to maintain two copies of the same mapping
TYPE_ALIASES = {
    "bruteforce": "brute_force", "brute-force": "brute_force", "brute force": "brute_force",
    "scan": "port_scan", "portscan": "port_scan", "port-scan": "port_scan", "port scan": "port_scan",
    "c&c": "c2", "cnc": "c2", "beacon": "c2", "malware_beacon": "c2",
    "ddos": "dos", "denial_of_service": "dos",
    "insider_threat": "insider",
}
KNOWN_ALERT_TYPES = set(CLASSES) | {"honeypot", "anomaly"}

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
FEATURE_NAMES = [
    "src_port", "dst_port", "confidence", "severity_rank",
    "dst_wellknown", "src_ephemeral", "dst_service", "mitre_id",
]

_SERVICE_CLASS = {}
for _p in (22, 2222, 3389, 3388, 5900):
    _SERVICE_CLASS[_p] = 1          # remote access
for _p in (53, 853):
    _SERVICE_CLASS[_p] = 2          # dns
for _p in (21, 23, 25, 110, 143, 389, 445, 1433, 3306, 5432):
    _SERVICE_CLASS[_p] = 3          # auth-bearing services
for _p in (80, 443, 8080, 8443):
    _SERVICE_CLASS[_p] = 4          # web


def normalize_type(value: Optional[str]) -> str:
    v = (value or "").strip().lower()
    return TYPE_ALIASES.get(v, v)


def _mitre_id(tactic: Optional[str]) -> int:
    m = re.search(r"(\d{4})", tactic or "")
    return int(m.group(1)) if m else 0


def build_features(src_port, dst_port, confidence, severity=None, mitre_tactic=None) -> np.ndarray:
    sp = int(src_port or 0)
    dp = int(dst_port or 0)
    return np.array([[
        sp,
        dp,
        float(confidence or 0.0),
        SEVERITY_RANK.get((severity or "medium").lower(), 1),
        1 if 0 < dp < 1024 else 0,
        1 if sp >= 32768 else 0,
        _SERVICE_CLASS.get(dp, 0),
        _mitre_id(mitre_tactic),
    ]], dtype=float)
