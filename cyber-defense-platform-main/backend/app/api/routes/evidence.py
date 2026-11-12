from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_role
from app.db.database import get_db
from app.models.incident import Incident
from app.services import evidence as ev
from app.services.audit import audit
from app.services.pcap import PcapError

router = APIRouter()


def _ser(i):
    return {"id": i.id, "incident_id": i.incident_id, "kind": i.kind, "sha256": i.sha256, "size_bytes": i.size_bytes,
            "packets": i.packets, "first_ts": i.first_ts, "last_ts": i.last_ts, "source": i.source,
            "note": i.note, "intact": ev.verify_item(i), "created_at": i.created_at}


async def _incident(db, incident_id):
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@router.get("/{incident_id}/evidence")
async def list_evidence(incident_id: int, db: AsyncSession = Depends(get_db), current_user=Depends(get_current_user)):
    await _incident(db, incident_id)
    return {"data": [_ser(i) for i in await ev.list_evidence(db, incident_id)]}


@router.post("/{incident_id}/evidence")
async def upload_evidence(incident_id: int, file: UploadFile = File(...), db: AsyncSession = Depends(get_db),
                          current_user=Depends(require_role("admin", "analyst"))):
    await _incident(db, incident_id)
    data = await file.read(ev.MAX_UPLOAD + 1)
    try:
        item = await ev.save_pcap(db, incident_id, data, "uploaded_pcap", f"upload:{current_user.username}", file.filename)
    except PcapError as e:
        raise HTTPException(status_code=422, detail=str(e))
    await audit(db, current_user.username, "evidence.upload", f"incident:{incident_id}", "ok",
                {"sha256": item.sha256, "packets": item.packets})
    return _ser(item)


@router.post("/{incident_id}/evidence/carve")
async def carve_evidence(incident_id: int, db: AsyncSession = Depends(get_db),
                         current_user=Depends(require_role("admin", "analyst"))):
    inc = await _incident(db, incident_id)
    item = await ev.carve(db, inc, current_user.username)
    if not item:
        raise HTTPException(status_code=404, detail="No matching packets: set PCAP_RING_DIR to a rolling capture "
                                                    "(tcpdump -G 300 -w ring/%s.pcap) and ensure the window is covered")
    await audit(db, current_user.username, "evidence.carve", f"incident:{incident_id}", "ok",
                {"sha256": item.sha256, "packets": item.packets})
    return _ser(item)
