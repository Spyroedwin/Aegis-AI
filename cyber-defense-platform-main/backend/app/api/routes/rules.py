from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from app.db.database import get_db
from app.models.rule import Rule
from app.api.deps import get_current_user, require_role

router = APIRouter()

class RuleToggle(BaseModel):
    enabled: bool

@router.get("")
async def get_rules(
    db: AsyncSession = Depends(get_db),
    current_user = Depends(get_current_user)
):
    result = await db.execute(select(Rule))
    rules = result.scalars().all()
    return {"data": rules}

@router.post("/{rule_id}/toggle")
async def toggle_rule(
    rule_id: int,
    payload: RuleToggle,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(require_role("admin"))
):
    result = await db.execute(select(Rule).where(Rule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.enabled = payload.enabled
    await db.commit()
    from app.services.audit import audit
    await audit(db, current_user.username, "rule.toggle", f"rule:{rule_id}", "ok", {"enabled": payload.enabled})
    return {"id": rule_id, "enabled": payload.enabled}
