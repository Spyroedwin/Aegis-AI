import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_role
from app.db.database import get_db
from app.models.incident import Incident
from app.models.signature import Signature
from app.services import sig_rules as R
from app.services.audit import audit
from app.services.sig_deploy import DeployError, canary_stats, deploy_signature, engine_status, rollback_signature
from app.services.sig_generate import build_candidates
from app.services.sig_validate import validate_signature
from app.core.config import settings

router = APIRouter()


class RejectPayload(BaseModel):
    reason: Optional[str] = Field(None, max_length=300)


class GeneratePayload(BaseModel):
    incident_id: int


class RollbackPayload(BaseModel):
    reason: str = Field(min_length=1, max_length=250)


def _summary(s: Signature) -> dict:
    rep = json.loads(s.validation) if s.validation else None
    return {"id": s.id, "rule": s.rule, "status": s.status, "generated_from": s.generated_from,
            "created_at": s.created_at, "sid": s.sid, "version": s.version, "origin": s.origin,
            "incident_id": s.incident_id, "validated": bool(rep and rep.get("passed")),
            "validation_failures": (rep or {}).get("failures", []), "approved_by": s.approved_by,
            "deployed_at": s.deployed_at, "rolled_back_at": s.rolled_back_at, "status_reason": s.status_reason}


async def _get(db, sig_id) -> Signature:
    sig = (await db.execute(select(Signature).where(Signature.id == sig_id))).scalar_one_or_none()
    if not sig:
        raise HTTPException(status_code=404, detail="Signature not found")
    return sig


@router.get("")
async def get_signatures(status: Optional[str] = Query(None, description="pending | canary | active | rejected | rolled_back | validation_failed"),
                         db: AsyncSession = Depends(get_db), current_user=Depends(get_current_user)):
    q = select(Signature)
    if status:
        q = q.where(Signature.status == status)
    return {"data": [_summary(s) for s in (await db.execute(q.order_by(Signature.id.desc()))).scalars().all()]}


@router.get("/engine/status")
async def get_engine_status(current_user=Depends(require_role("admin", "analyst"))):
    """Why would a deploy fail? Every prerequisite, checked live, with the fix for each."""
    import asyncio
    return await asyncio.to_thread(engine_status)


@router.get("/{sig_id}")
async def get_signature(sig_id: int, db: AsyncSession = Depends(get_db), current_user=Depends(get_current_user)):
    sig = await _get(db, sig_id)
    out = _summary(sig)
    out["validation"] = json.loads(sig.validation) if sig.validation else None
    out["provenance"] = json.loads(sig.provenance) if sig.provenance else None
    if sig.status == "canary":
        out["canary"] = await canary_stats(db, sig)
    return out


@router.post("/generate")
async def generate(payload: GeneratePayload, db: AsyncSession = Depends(get_db),
                   current_user=Depends(require_role("admin", "analyst"))):
    """Derive candidate rule(s) from the incident's captured evidence, then validate them."""
    inc = (await db.execute(select(Incident).where(Incident.id == payload.incident_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    cands, summary = await build_candidates(db, inc)
    rejected = {s.rule_sha256 for s in (await db.execute(select(Signature).where(Signature.status == "rejected"))).scalars().all()}
    created, skipped = [], 0
    for c in cands:
        fp = R.rule_fingerprint(c.rule)
        dup = (await db.execute(select(Signature).where(Signature.rule_sha256 == fp,
                                                        Signature.status.in_(["pending", "canary", "active"])))).scalars().first()
        if fp in rejected or dup:
            skipped += 1
            continue
        sig = Signature(rule=c.rule, status="pending", generated_from=f"{c.origin}:incident_{inc.id}", origin=c.origin,
                        incident_id=inc.id, rule_sha256=fp, version=1)
        db.add(sig)
        await db.flush()
        sig.sid = R.SID_MIN + sig.id
        sig.rule = R.with_ids(c.rule, sig.sid, 1)
        sig.provenance = json.dumps({"evidence_summary": summary, "generator": {"origin": c.origin, **c.rationale},
                                     "created_by": current_user.username})
        await db.commit()
        await validate_signature(db, sig)
        created.append(sig)
    await audit(db, current_user.username, "signature.generate", f"incident:{inc.id}", "ok" if created else "empty",
                {"created": [s.id for s in created], "skipped_duplicates_or_rejected": skipped, "reason": summary.get("reason")})
    return {"data": [_summary(s) for s in created], "evidence": summary, "skipped": skipped,
            "message": summary.get("reason") if not created else None}


@router.post("/{sig_id}/validate")
async def validate(sig_id: int, db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin", "analyst"))):
    sig = await _get(db, sig_id)
    if sig.status not in ("pending", "validation_failed"):
        raise HTTPException(status_code=409, detail=f"signature is '{sig.status}'")
    rep = await validate_signature(db, sig)
    await audit(db, current_user.username, "signature.validate", f"sig:{sig_id}", "ok" if rep["passed"] else "failed",
                {"failures": rep["failures"]})
    return rep


@router.post("/{sig_id}/approve")
async def approve_signature(sig_id: int, db: AsyncSession = Depends(get_db), current_user=Depends(require_role("admin"))):
    """Admin approval = staged deploy: validated -> written -> engine reloaded -> verified -> canary."""
    sig = await _get(db, sig_id)
    # Approving should just work: validate now if it has never been validated (or the rule changed).
    if sig.status in ("pending", "validation_failed"):
        rep = json.loads(sig.validation) if sig.validation else None
        if not rep or rep.get("rule_fingerprint") != R.rule_fingerprint(sig.rule):
            rep = await validate_signature(db, sig)
        if not rep.get("passed"):
            await audit(db, current_user.username, "signature.deploy", f"sig:{sig_id}", "failed",
                        {"validation_failures": rep.get("failures")})
            raise HTTPException(status_code=409, detail="Validation failed: " + "; ".join(rep.get("failures") or ["unknown"]))
        await db.refresh(sig)
    try:
        return await deploy_signature(db, sig, current_user.username)
    except DeployError as e:
        await audit(db, current_user.username, "signature.deploy", f"sig:{sig_id}", "failed", {"error": str(e)})
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/{sig_id}/reject")
async def reject_signature(sig_id: int, payload: RejectPayload = RejectPayload(), db: AsyncSession = Depends(get_db),
                           current_user=Depends(require_role("admin"))):
    sig = await _get(db, sig_id)
    if sig.status not in ("pending", "validation_failed"):
        raise HTTPException(status_code=409, detail=f"signature is '{sig.status}'; use /rollback for deployed rules")
    sig.status, sig.status_reason = "rejected", payload.reason
    sig.rule_sha256 = sig.rule_sha256 or R.rule_fingerprint(sig.rule)
    await db.commit()
    await audit(db, current_user.username, "signature.reject", f"sig:{sig_id}", "ok", {"reason": payload.reason})
    return {"status": "rejected"}


@router.post("/{sig_id}/rollback")
async def rollback(sig_id: int, payload: RollbackPayload, db: AsyncSession = Depends(get_db),
                   current_user=Depends(require_role("admin"))):
    sig = await _get(db, sig_id)
    try:
        return await rollback_signature(db, sig, current_user.username, payload.reason)
    except DeployError as e:
        await audit(db, current_user.username, "signature.rollback", f"sig:{sig_id}", "failed", {"error": str(e)})
        raise HTTPException(status_code=409, detail=str(e))
