"""Forensic evidence store: original/carved PCAPs with SHA-256, timestamps and provenance.

Real captures only. The incident export falls back to a clearly-labelled synthetic demo file
when no evidence exists, never silently."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.alert import Alert
from app.models.evidence import EvidenceItem
from app.models.incident import Incident
from app.services import pcap as P

MAX_UPLOAD = 50 * 1024 * 1024


def _alert_ids(incident: Incident) -> list[int]:
    raw = incident.alert_ids
    raw = json.loads(raw) if isinstance(raw, str) else (raw or [])
    out = []
    for x in raw:
        try:
            out.append(int(x))
        except (TypeError, ValueError):
            pass
    return out


async def incident_alerts(db: AsyncSession, incident: Incident) -> list[Alert]:
    ids = _alert_ids(incident)
    if not ids:
        return []
    return list((await db.execute(select(Alert).where(Alert.id.in_(ids)).order_by(Alert.timestamp))).scalars().all())


def _store(incident_id: int, data: bytes) -> tuple[str, str]:
    sha = hashlib.sha256(data).hexdigest()
    d = Path(settings.EVIDENCE_DIR) / "pcaps" / str(incident_id)
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{sha[:16]}.pcap"
    if not path.exists():
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        os.chmod(path, 0o440)
    return sha, str(path)


async def save_pcap(db: AsyncSession, incident_id: int, data: bytes, kind: str, source: str, note: str | None = None) -> EvidenceItem:
    if len(data) > MAX_UPLOAD:
        raise P.PcapError("file exceeds 50 MB")
    with tempfile.NamedTemporaryFile(suffix=".pcap") as t:      # validate before keeping
        t.write(data); t.flush()
        info = P.pcap_summary(t.name)
    if info["packets"] == 0:
        raise P.PcapError("pcap contains no packets")
    sha, path = _store(incident_id, data)
    existing = (await db.execute(select(EvidenceItem).where(
        EvidenceItem.incident_id == incident_id, EvidenceItem.sha256 == sha))).scalar_one_or_none()
    if existing:
        return existing
    item = EvidenceItem(incident_id=incident_id, kind=kind, path=path, sha256=sha, size_bytes=len(data),
                        packets=info["packets"], first_ts=info["first_ts"], last_ts=info["last_ts"],
                        source=source, note=note)
    db.add(item)
    await db.commit()
    await db.refresh(item)
    return item


async def list_evidence(db: AsyncSession, incident_id: int) -> list[EvidenceItem]:
    return list((await db.execute(select(EvidenceItem).where(EvidenceItem.incident_id == incident_id)
                                  .order_by(EvidenceItem.id))).scalars().all())


def verify_item(item: EvidenceItem) -> bool:
    try:
        return hashlib.sha256(Path(item.path).read_bytes()).hexdigest() == item.sha256
    except OSError:
        return False


async def carve(db: AsyncSession, incident: Incident, actor: str, pad_s: int = 30) -> EvidenceItem | None:
    """Cut the packets for this incident (by IP + time window) out of the rolling capture ring."""
    ring = settings.PCAP_RING_DIR
    if not ring or not Path(ring).is_dir():
        return None
    alerts = await incident_alerts(db, incident)
    if not alerts:
        return None
    ips = {a.src_ip for a in alerts}
    ts = [(a.timestamp if a.timestamp.tzinfo else a.timestamp.replace(tzinfo=timezone.utc)).timestamp() for a in alerts]
    lo, hi = min(ts) - pad_s, max(ts) + pad_s
    keep: list[P.Packet] = []
    link = P.LINK_ETHERNET
    for f in sorted(Path(ring).glob("*.pcap*")):
        if f.stat().st_mtime < lo:
            continue
        try:
            for pk in P.read_packets(f):
                if lo <= pk.ts <= hi:
                    d = P.dissect(pk)
                    if d and (d.src in ips or d.dst in ips):
                        keep.append(pk)
                        link = pk.link
        except P.PcapError:
            continue
    if not keep:
        return None
    keep.sort(key=lambda p: p.ts)
    with tempfile.NamedTemporaryFile(suffix=".pcap") as t:
        P.write_packets(t.name, keep, link)
        data = Path(t.name).read_bytes()
    return await save_pcap(db, incident.id, data, "carved_pcap", f"carved:{actor}",
                           note=f"ips={sorted(ips)} window=[{lo:.0f},{hi:.0f}] from {ring}")
