from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional
from app.db.database import get_db
from app.models.cve import CVE
from app.api.deps import get_current_user, require_role

router = APIRouter()


@router.get("")
async def get_cves(
    severity: Optional[str] = Query(None, description="Filter by severity"),
    patchable: Optional[bool] = Query(None, description="Filter to patchable CVEs only"),
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    query = select(CVE)
    if severity:
        query = query.where(CVE.severity == severity)
    if patchable is not None:
        query = query.where(CVE.patchable == patchable)
    result = await db.execute(query)
    cves = result.scalars().all()
    return {"data": cves}


@router.post("/{cve_id}/patch")
async def patch_cve(
    cve_id: str,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(require_role("admin")),
):
    result = await db.execute(select(CVE).where(CVE.cve_id == cve_id))
    cve = result.scalar_one_or_none()
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    if not cve.patchable:
        raise HTTPException(status_code=400, detail="CVE is not patchable")
    return {"status": "patching", "cve_id": cve_id}
