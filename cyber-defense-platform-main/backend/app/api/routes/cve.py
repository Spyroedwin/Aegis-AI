from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_role
from app.db.database import get_db
from app.models.cve import CVE
from app.services.cve_scanner import patch_package, run_scan, scan_state

router = APIRouter()
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _ser(c: CVE) -> dict:
    return {"cve_id": c.cve_id, "severity": c.severity, "component": c.component,
            "current_version": c.current_version, "fix_version": c.fix_version, "patchable": bool(c.patchable)}


@router.get("")
async def get_cves(
    severity: Optional[str] = Query(None),
    patchable: Optional[bool] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = select(CVE)
    if severity:
        q = q.where(CVE.severity == severity.lower())
    if patchable is not None:
        q = q.where(CVE.patchable == patchable)
    rows = (await db.execute(q)).scalars().all()
    rows.sort(key=lambda c: (_ORDER.get(c.severity, 9), c.cve_id))
    data = [_ser(c) for c in rows]
    return {"data": data, "total": len(data), "page": 1, "pages": 1, "scan": scan_state()}


@router.post("/scan")
async def scan_now(force: bool = True, db: AsyncSession = Depends(get_db),
                   current_user=Depends(require_role("admin"))):
    return await run_scan(db, force=force)


@router.post("/{cve_id}/patch")
async def patch_cve(cve_id: str, db: AsyncSession = Depends(get_db),
                    current_user=Depends(require_role("admin"))):
    cve = (await db.execute(select(CVE).where(CVE.cve_id == cve_id))).scalar_one_or_none()
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    if not cve.patchable:
        raise HTTPException(status_code=400, detail="CVE is not patchable")
    return await patch_package(db, cve)
