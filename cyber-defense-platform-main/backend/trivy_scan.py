"""
trivy_scan.py
==============
Scans the project (backend Python deps + frontend npm deps) for known CVEs
using Trivy, and upserts the results into the `cves` table so GET /v1/cves
returns real data instead of an empty list.

This was the missing piece behind the empty CVE tab: the CVE model and
routes existed, but nothing ever populated the table -- there was no Trivy
integration at all.

Run manually:
    cd backend && python trivy_scan.py

Also runs automatically on backend startup and every AEGIS_CVE_SCAN_INTERVAL_HOURS
(default 6, matching the project plan's "cached 6hr") via main.py.

Requires the `trivy` CLI on PATH:
    Windows : winget install AquaSecurity.trivy      (or choco install trivy)
    WSL/Linux:
        sudo apt-get install -y wget apt-transport-https gnupg lsb-release
        wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo apt-key add -
        echo "deb https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | sudo tee /etc/apt/sources.list.d/trivy.list
        sudo apt-get update && sudo apt-get install -y trivy
"""

import asyncio
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.db.database import AsyncSessionLocal
from app.models.cve import CVE
from sqlalchemy import delete

# Scan the whole project (backend requirements.txt + frontend package-lock.json)
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TRIVY_TIMEOUT_SEC = 300


def _severity(s: str) -> str:
    return {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(
        (s or "").upper(), "low"
    )


def run_trivy() -> list[dict]:
    """Runs `trivy fs` against the project root and returns a flat list of
    {cve_id, severity, component, current_version, fix_version, patchable}."""
    if not shutil.which("trivy"):
        print("Trivy is not installed or not on PATH. See the docstring at the top "
              "of this file for install commands. Skipping scan.")
        return []

    cmd = ["trivy", "fs", "--format", "json", "--scanners", "vuln",
           "--quiet", PROJECT_ROOT]
    print(f"Running: {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=TRIVY_TIMEOUT_SEC)
    except FileNotFoundError:
        print("Trivy is not installed or not on PATH. Skipping scan.")
        return []
    except subprocess.TimeoutExpired:
        print(f"Trivy scan timed out after {TRIVY_TIMEOUT_SEC}s. Skipping.")
        return []

    if proc.returncode not in (0, 1):  # trivy returns 1 if vulns found with --exit-code set; we didn't set it, so expect 0
        print(f"Trivy exited {proc.returncode}: {proc.stderr[:500]}")

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        print(f"Could not parse Trivy output as JSON: {proc.stdout[:300]} / stderr: {proc.stderr[:300]}")
        return []

    return parse_trivy_report(report)


def parse_trivy_report(report: dict) -> list[dict]:
    rows = []
    seen = set()
    for result in report.get("Results", []):
        target = result.get("Target", "?")
        for v in result.get("Vulnerabilities", []) or []:
            cve_id = v.get("VulnerabilityID")
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)
            fix_version = v.get("FixedVersion") or None
            rows.append({
                "cve_id": cve_id,
                "severity": _severity(v.get("Severity")),
                "component": f"{v.get('PkgName', 'unknown')} ({target})",
                "current_version": v.get("InstalledVersion"),
                "fix_version": fix_version,
                "patchable": bool(fix_version),
            })
    return rows


async def save_cves(rows: list[dict]):
    async with AsyncSessionLocal() as db:
        # Full refresh each scan -- simplest way to keep the table matching
        # the latest Trivy report without diffing/merge logic.
        await db.execute(delete(CVE))
        for row in rows:
            db.add(CVE(**row))
        await db.commit()
    print(f"Saved {len(rows)} CVE(s) to the database.")


async def scan_and_save():
    rows = run_trivy()
    if rows:
        await save_cves(rows)
    else:
        print("No vulnerabilities found (or Trivy unavailable) -- CVE table left unchanged.")
    return rows


if __name__ == "__main__":
    asyncio.run(scan_and_save())
