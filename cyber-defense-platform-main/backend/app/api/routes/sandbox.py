import httpx
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_role
from app.db.database import get_db
from app.services import sandbox as sb
from app.services.audit import audit

router = APIRouter()
MAX_SAMPLE = 32 * 1024 * 1024


def _wrap(e: Exception):
    if isinstance(e, sb.SandboxDisabled):
        return HTTPException(status_code=503, detail=str(e))
    if isinstance(e, httpx.HTTPStatusError):
        return HTTPException(status_code=502, detail=f"sandbox returned {e.response.status_code}")
    return HTTPException(status_code=502, detail=f"sandbox unreachable: {e}")


@router.post("/submit")
async def submit(file: UploadFile = File(...), db: AsyncSession = Depends(get_db),
                 current_user=Depends(require_role("admin", "analyst"))):
    data = await file.read(MAX_SAMPLE + 1)
    if len(data) > MAX_SAMPLE:
        raise HTTPException(status_code=413, detail="sample larger than 32 MB")
    try:
        res = await sb.submit_file(file.filename or "sample.bin", data)
    except Exception as e:  # noqa: BLE001
        raise _wrap(e)
    await audit(db, current_user.username, "sandbox.submit", f"task:{res['task_id']}", "ok",
                {"sha256": res["sha256"], "size": res["size_bytes"], "filename": file.filename})
    return {"task_id": res["task_id"], "sha256": res["sha256"]}


@router.get("/{task_id}")
async def status(task_id: int, current_user=Depends(get_current_user)):
    try:
        return await sb.task_status(task_id)
    except Exception as e:  # noqa: BLE001
        raise _wrap(e)


@router.get("/{task_id}/iocs")
async def iocs(task_id: int, current_user=Depends(get_current_user)):
    try:
        return sb.extract_iocs(await sb.fetch_report(task_id))
    except Exception as e:  # noqa: BLE001
        raise _wrap(e)
