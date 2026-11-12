"""Staged deployment of validated signatures into Suricata, verified reload, monitored canary,
automatic rollback.  Everything that touches the live ruleset is serialised by one lock and
is reversible: the previous ruleset file is always backed up and restored on any failure."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.alert import Alert
from app.models.signature import Signature
from app.services import sig_rules as R
from app.services.audit import audit
from app.services.sig_validate import validate_signature
from app.services.websocket_manager import manager

log = logging.getLogger("aegis.sigdeploy")
_lock = asyncio.Lock()
LIVE = ("canary", "active")
KEEP_BACKUPS = 10


class DeployError(RuntimeError):
    pass


def _aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── Suricata control (replaceable in tests) ───────────────────────────────────
def _suricatasc(cmd: str) -> dict:
    exe = shutil.which(settings.SURICATASC_BIN)
    if not exe:
        raise DeployError(f"{settings.SURICATASC_BIN} not found: cannot reload or verify the running engine")
    r = subprocess.run([exe, "-c", cmd], capture_output=True, text=True, timeout=60)
    out = (r.stdout + r.stderr)
    m = re.search(r"\{.*\}", out, re.S)
    if r.returncode != 0 or not m:
        raise DeployError(f"suricatasc '{cmd}' failed: {out[-200:]}")
    data = json.loads(m.group(0))
    if data.get("return") != "OK":
        raise DeployError(f"suricatasc '{cmd}' returned {data}")
    return data


def engine_rule_counts() -> dict:
    msg = _suricatasc("ruleset-stats").get("message", [{}])
    entry = msg[0] if isinstance(msg, list) and msg else {}
    return {"loaded": int(entry.get("rules_loaded", 0)), "failed": int(entry.get("rules_failed", 0))}


def reload_engine() -> dict:
    _suricatasc("ruleset-reload-nonblocking")
    return engine_rule_counts()


# ── ruleset file management ──────────────────────────────────────────────────
def render_ruleset(sigs: list[Signature]) -> str:
    head = ("# AEGIS managed ruleset - DO NOT EDIT BY HAND. Generated "
            f"{datetime.now(timezone.utc).isoformat()}; {len(sigs)} rule(s).\n")
    return head + "".join(f"{s.rule.strip()}\n" for s in sorted(sigs, key=lambda x: x.sid or 0))


def _write_atomic(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    b = path.with_name(f"{path.name}.bak.{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}")
    shutil.copy2(path, b)
    for old in sorted(path.parent.glob(f"{path.name}.bak.*"))[:-KEEP_BACKUPS]:
        old.unlink(missing_ok=True)
    return b


async def _live(db: AsyncSession) -> list[Signature]:
    return list((await db.execute(select(Signature).where(Signature.status.in_(LIVE)))).scalars().all())


async def _apply_ruleset(db: AsyncSession, new_set: list[Signature], expected_delta: int) -> dict:
    """Write + test + reload + verify. Restores the previous file on ANY failure."""
    path = Path(settings.SURICATA_RULES_FILE)
    text = render_ruleset(new_set)
    t = await asyncio.to_thread(R.suricata_test, text)
    if not t["ok"]:
        raise DeployError("full-ruleset syntax test failed: " + "; ".join(t["errors"] or [t["output_tail"][-160:]]))
    before = await asyncio.to_thread(engine_rule_counts)
    backup = _backup(path)
    _write_atomic(path, text)
    try:
        after = await asyncio.to_thread(reload_engine)
        if after["failed"] != 0:
            raise DeployError(f"engine reports {after['failed']} failed rule(s) after reload")
        if after["loaded"] - before["loaded"] != expected_delta:
            raise DeployError(f"engine rule count changed by {after['loaded'] - before['loaded']}, expected {expected_delta}")
    except Exception:
        if backup:
            shutil.copy2(backup, path)
        else:
            path.unlink(missing_ok=True)
        try:
            await asyncio.to_thread(reload_engine)
        except Exception as e2:  # noqa: BLE001
            log.error("restore reload also failed: %s", e2)
        raise
    return {"file": str(path), "file_sha256": R.sha256_file(path), "backup": str(backup) if backup else None,
            "rules_before": before["loaded"], "rules_after": after["loaded"], "rule_file_in_config": _config_mentions(path)}


def _config_mentions(path: Path) -> bool:
    try:
        return path.name in Path(settings.SURICATA_CONFIG).read_text()
    except OSError:
        return False


def _prov(sig: Signature) -> dict:
    return json.loads(sig.provenance) if sig.provenance else {}


async def deploy_signature(db: AsyncSession, sig: Signature, actor: str) -> dict:
    async with _lock:
        if sig.status != "pending":
            raise DeployError(f"signature is '{sig.status}', only 'pending' signatures can be deployed")
        # Re-validate if the stored report is missing/stale/failed: approval never rides on old evidence.
        rep = json.loads(sig.validation) if sig.validation else None
        if not rep or rep.get("rule_fingerprint") != R.rule_fingerprint(sig.rule) or not rep.get("passed"):
            raise DeployError("signature has not passed validation (run /validate and fix the failures)")
        live = await _live(db)
        info = await _apply_ruleset(db, live + [sig], expected_delta=1)
        now = datetime.now(timezone.utc)
        sig.status, sig.approved_by, sig.deployed_at = "canary", actor, now
        prov = _prov(sig)
        prov["approval"] = {"by": actor, "at": now.isoformat()}
        prov["deployment"] = {"at": now.isoformat(), "version": sig.version, **info}
        sig.provenance = json.dumps(prov)
        await db.commit()
    await audit(db, actor, "signature.deploy", f"sig:{sig.id}", "ok", {"sid": sig.sid, "version": sig.version, **info})
    await manager.broadcast({"event": "signature_deployed", "id": sig.id, "sid": sig.sid, "status": "canary"})
    return {"status": "canary", "sid": sig.sid, "deployment": info,
            "canary_window_minutes": settings.SIG_CANARY_WINDOW_MIN}


async def rollback_signature(db: AsyncSession, sig: Signature, actor: str, reason: str) -> dict:
    async with _lock:
        if sig.status not in LIVE:
            raise DeployError(f"signature is '{sig.status}', nothing to roll back")
        rest = [s for s in await _live(db) if s.id != sig.id]
        info = await _apply_ruleset(db, rest, expected_delta=-1)
        now = datetime.now(timezone.utc)
        sig.status, sig.rolled_back_at, sig.status_reason = "rolled_back", now, reason[:250]
        prov = _prov(sig)
        prov["outcome"] = {"result": "rolled_back", "at": now.isoformat(), "reason": reason, "by": actor, **info}
        sig.provenance = json.dumps(prov)
        await db.commit()
    await audit(db, actor, "signature.rollback", f"sig:{sig.id}", "ok", {"sid": sig.sid, "reason": reason})
    await manager.broadcast({"event": "signature_rolled_back", "id": sig.id, "sid": sig.sid, "reason": reason})
    return {"status": "rolled_back", "sid": sig.sid, "reason": reason, "deployment": info}


async def canary_stats(db: AsyncSession, sig: Signature) -> dict:
    since = _aware(sig.deployed_at)
    # SQLite stores alert timestamps at 1s granularity and compares them as strings, so widen by 1s
    naive = since.replace(tzinfo=None, microsecond=0) - timedelta(seconds=1)
    rows = (await db.execute(select(Alert.disposition, func.count()).where(
        Alert.signature_id == sig.sid, Alert.timestamp >= naive).group_by(Alert.disposition))).all()
    by = {d or "unreviewed": n for d, n in rows}
    total = sum(by.values())
    reviewed = by.get("true_positive", 0) + by.get("false_positive", 0)
    minutes = max((datetime.now(timezone.utc) - since).total_seconds() / 60, 1 / 60)
    return {"alerts": total, "true_positive": by.get("true_positive", 0), "false_positive": by.get("false_positive", 0),
            "unreviewed": by.get("unreviewed", 0), "reviewed": reviewed,
            "fp_ratio": (by.get("false_positive", 0) / reviewed) if reviewed else None,
            "alerts_per_min": total / minutes, "minutes": minutes}


async def evaluate_canaries(db: AsyncSession) -> list[dict]:
    """Roll back degraded canaries, promote clean ones. Called by the maintenance loop."""
    events = []
    for sig in (await db.execute(select(Signature).where(Signature.status == "canary"))).scalars().all():
        st = await canary_stats(db, sig)
        reason = None
        if st["reviewed"] >= 5 and st["fp_ratio"] is not None and st["fp_ratio"] > settings.SIG_ROLLBACK_FP_RATIO:
            reason = f"false-positive ratio {st['fp_ratio']:.2f} > {settings.SIG_ROLLBACK_FP_RATIO}"
        elif st["alerts"] >= 10 and st["alerts_per_min"] > settings.SIG_ROLLBACK_MAX_ALERTS_PER_MIN:
            reason = f"alert flood: {st['alerts_per_min']:.1f}/min > {settings.SIG_ROLLBACK_MAX_ALERTS_PER_MIN}"
        try:
            if reason:
                await rollback_signature(db, sig, "system", f"automatic: {reason}")
                events.append({"sid": sig.sid, "event": "rolled_back", "reason": reason})
            elif st["minutes"] >= settings.SIG_CANARY_WINDOW_MIN:
                sig.status = "active"
                prov = _prov(sig)
                prov["outcome"] = {"result": "promoted", "at": datetime.now(timezone.utc).isoformat(), "canary": st}
                sig.provenance = json.dumps(prov)
                await db.commit()
                await audit(db, "system", "signature.promote", f"sig:{sig.id}", "ok", {"sid": sig.sid, "canary": st})
                events.append({"sid": sig.sid, "event": "promoted"})
        except DeployError as e:
            log.error("canary action for sid %s failed: %s", sig.sid, e)
            await audit(db, "system", "signature.canary_action", f"sig:{sig.id}", "failed", {"error": str(e)})
    return events
