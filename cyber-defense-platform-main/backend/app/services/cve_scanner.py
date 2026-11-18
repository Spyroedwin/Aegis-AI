"""Dependency CVE scanning (Trivy primary, OSV.dev fallback) and safe patching.

patchable == a fix version exists AND it is the same major version as the one
installed (the plan's "non-breaking updates only" rule).
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from importlib import metadata
from pathlib import Path

import httpx
from packaging.version import InvalidVersion, Version
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import procs
from app.core.config import settings
from app.models.cve import CVE

log = logging.getLogger("aegis.cve")
BACKEND_DIR = Path(__file__).resolve().parents[2]
REQ_FILE = BACKEND_DIR / "requirements.txt"
_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}
_scan_lock = asyncio.Lock()
_patch_lock = asyncio.Lock()
_state = {"last_scan": None, "engine": None, "error": None}


def scan_state() -> dict:
    return dict(_state)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _same_major(cur: str | None, fix: str | None) -> bool:
    try:
        return bool(cur and fix) and Version(cur).major == Version(fix).major
    except InvalidVersion:
        return False


def _pick_fix(cur: str | None, fixed: str | None) -> str | None:
    """Trivy may report several fixed versions ('1.2.9, 2.0.1'); prefer a non-breaking one."""
    cands = [v.strip() for v in re.split(r"[,;]", fixed or "") if v.strip()]
    for v in cands:
        if _same_major(cur, v):
            return v
    return cands[0] if cands else None


def _row(cve_id, sev, pkg, cur, fixed) -> dict:
    fix = _pick_fix(cur, fixed)
    return {"cve_id": cve_id, "severity": _SEV.get((sev or "").upper(), "medium"), "component": pkg,
            "current_version": cur, "fix_version": fix, "patchable": _same_major(cur, fix)}


def parse_trivy(doc: dict) -> list[dict]:
    out: dict[str, dict] = {}
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            r = _row(v.get("VulnerabilityID"), v.get("Severity"), v.get("PkgName"),
                     v.get("InstalledVersion"), v.get("FixedVersion"))
            prev = out.get(r["cve_id"])
            if not prev or (r["patchable"] and not prev["patchable"]):
                out[r["cve_id"]] = r
    return list(out.values())


async def _scan_trivy() -> list[dict]:
    binary = settings.TRIVY_BIN if shutil.which(settings.TRIVY_BIN) else None
    if not binary:
        raise FileNotFoundError(f"trivy binary '{settings.TRIVY_BIN}' not found")
    rc, out, err = await procs.run([binary, "fs", "--scanners", "vuln", "--format", "json", "--quiet", str(BACKEND_DIR)],
                                   timeout=300)
    if rc != 0:
        raise RuntimeError(f"trivy exited {rc}: {err[:300]}")
    return parse_trivy(json.loads(out or "{}"))


def _requirement_names() -> list[str]:
    names = []
    for line in REQ_FILE.read_text().splitlines() if REQ_FILE.exists() else []:
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)", line)
        if m and not line.strip().startswith("#"):
            names.append(m.group(1))
    return sorted(set(names))


async def _scan_osv() -> list[dict]:
    """Fallback: ask OSV.dev about the INSTALLED version of every requirement."""
    pkgs = []
    for n in _requirement_names():
        try:
            pkgs.append((n, metadata.version(n)))
        except metadata.PackageNotFoundError:
            continue
    if not pkgs:
        return []
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post("https://api.osv.dev/v1/querybatch", json={"queries": [
            {"package": {"name": _norm(n), "ecosystem": "PyPI"}, "version": v} for n, v in pkgs]})
        r.raise_for_status()
        results = r.json().get("results", [])
        out: dict[str, dict] = {}
        for (name, ver), res in zip(pkgs, results):
            for v in res.get("vulns", []):
                detail = (await c.get(f"https://api.osv.dev/v1/vulns/{v['id']}")).json()
                cve = next((a for a in detail.get("aliases", []) if a.startswith("CVE-")), v["id"])
                sev = (detail.get("database_specific") or {}).get("severity", "MEDIUM")
                fixed = None
                for aff in detail.get("affected", []):
                    if _norm(aff.get("package", {}).get("name", "")) != _norm(name):
                        continue
                    for rng in aff.get("ranges", []):
                        fixes = [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
                        if fixes:
                            fixed = ", ".join(fixes)
                row = _row(cve, sev, name, ver, fixed)
                prev = out.get(cve)
                if not prev or (row["patchable"] and not prev["patchable"]):
                    out[cve] = row
        return list(out.values())


async def run_scan(db: AsyncSession, force: bool = False) -> dict:
    async with _scan_lock:
        last = _state["last_scan"]
        if not force and last and datetime.now(timezone.utc) - last < timedelta(hours=settings.CVE_CACHE_HOURS):
            return {"cached": True, **scan_state()}
        engine, rows = "trivy", None
        try:
            rows = await _scan_trivy()
        except Exception as e:  # noqa: BLE001
            log.warning("trivy unavailable (%s) - falling back to OSV.dev", e)
            try:
                engine, rows = "osv", await _scan_osv()
            except Exception as e2:  # noqa: BLE001
                _state.update(error=f"trivy: {e}; osv: {e2}")
                log.error("CVE scan failed: %s", _state["error"])
                return {"cached": False, **scan_state()}
        seen = {r["cve_id"] for r in rows}
        existing = {c.cve_id: c for c in (await db.execute(select(CVE))).scalars().all()}
        for r in rows:
            if r["cve_id"] in existing:
                for k, v in r.items():
                    setattr(existing[r["cve_id"]], k, v)
            else:
                db.add(CVE(**r))
        stale = [cid for cid in existing if cid not in seen]
        if stale:
            await db.execute(delete(CVE).where(CVE.cve_id.in_(stale)))
        await db.commit()
        _state.update(last_scan=datetime.now(timezone.utc), engine=engine, error=None)
        log.info("CVE scan via %s: %d findings, %d patchable", engine, len(rows), sum(r["patchable"] for r in rows))
        return {"cached": False, "count": len(rows), **scan_state()}


def _msg_hint(output: str, component: str, version: str) -> str:
    low = output.lower()
    cmd = f"pip install {component}=={version}"
    if "permission" in low or "access is denied" in low or "winerror 5" in low or "being used by another process" in low:
        return (f"{output[-240:].strip()}  |  A loaded library file is locked by the running API (Windows). "
                f"Stop the API, then run: python -m pip install {component}=={version}  (patch recorded in requirements.txt on success)")
    if "no matching distribution" in low or "could not find a version" in low:
        return f"{output[-240:].strip()}  |  version {version} is not available for this Python/platform; try: {cmd}"
    if "conflict" in low or "incompatible" in low:
        return f"{output[-300:].strip()}  |  dependency conflict; resolve manually with: {cmd}"
    return output[-300:].strip()


async def patch_package(db: AsyncSession, cve: CVE) -> dict:
    """pip-install the non-breaking fix into THIS interpreter, pin it in requirements.txt, verify, drop the row.
    The running process keeps the old code until restarted - the response says so."""
    base = {"cve_id": cve.cve_id, "component": cve.component, "from": cve.current_version, "to": cve.fix_version}
    if not cve.patchable or not cve.fix_version:
        return {"status": "failed", **base, "message": "not patchable (no non-breaking fix)"}
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", cve.component) or not re.fullmatch(r"[A-Za-z0-9_.+!-]+", cve.fix_version):
        return {"status": "failed", **base, "message": "refusing unsafe package/version string"}
    async with _patch_lock:
        rc, out, err = await procs.run(
            [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
             f"{cve.component}=={cve.fix_version}"], timeout=300)
        text = (out + "\n" + err).strip()
        if rc != 0:
            return {"status": "failed", **base, "message": _msg_hint(text or f"pip exited {rc}", cve.component, cve.fix_version),
                    "manual_command": f"python -m pip install {cve.component}=={cve.fix_version}"}
        try:
            installed = metadata.version(cve.component)
        except metadata.PackageNotFoundError:
            installed = None
        # importlib.metadata caches nothing across calls for dist-info on disk, but be explicit
        if installed != cve.fix_version:
            return {"status": "failed", **base, "message": f"pip reported success but installed version is {installed}, expected {cve.fix_version}"}
        if REQ_FILE.exists():
            txt = REQ_FILE.read_text()
            new = re.sub(rf"(?im)^({re.escape(cve.component)}(?:\[[^\]]*\])?)==[^\s#]+",
                         rf"\g<1>=={cve.fix_version}", txt)
            if new != txt:
                REQ_FILE.write_text(new)
        await db.delete(cve)
        await db.commit()
        return {"status": "done", **base, "restart_required": True,
                "message": f"{cve.component} {cve.current_version} -> {cve.fix_version} installed and pinned; restart the API to load it"}
