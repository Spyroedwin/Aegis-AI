# app/api/routes/admin.py
import logging
from fastapi import APIRouter, Depends, HTTPException, Header
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional
from pydantic import BaseModel

from app.db.database import get_db
from app.models.user import User
from app.schemas.user import UserResponse
from app.core.security import verify_password, hash_password
from app.core.config import settings
from app.api.deps import require_role

logger = logging.getLogger(__name__)
router = APIRouter()

# ── helpers ──────────────────────────────────────────────────

def _verify_master(master_password: Optional[str]) -> None:
    """Raises 403 if master password is missing or wrong."""
    if not master_password:
        raise HTTPException(status_code=403, detail="Master password required")
    if not verify_password(master_password, settings.MASTER_PASSWORD_HASH):
        raise HTTPException(status_code=403, detail="Invalid master password")


# ── schemas ──────────────────────────────────────────────────

class VerifyMasterRequest(BaseModel):
    master_password: str

class ChangeMasterRequest(BaseModel):
    current_master_password: str
    new_master_password: str

class ChangeRoleRequest(BaseModel):
    role: str  # admin | analyst | viewer


# ── endpoints ────────────────────────────────────────────────

@router.post("/verify-master")
async def verify_master(
    payload: VerifyMasterRequest,
    _: User = Depends(require_role("admin")),
):
    """Verify the master password. Returns ok=true if correct."""
    if not verify_password(payload.master_password, settings.MASTER_PASSWORD_HASH):
        raise HTTPException(status_code=403, detail="Invalid master password")
    return {"ok": True}


@router.get("/users", response_model=list[UserResponse])
async def list_users(
    _: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """List all users. Admin JWT required."""
    result = await db.execute(select(User).order_by(User.created_at))
    return result.scalars().all()


@router.patch("/users/{user_id}/role", response_model=UserResponse)
async def change_role(
    user_id: int,
    payload: ChangeRoleRequest,
    master_password: Optional[str] = Header(None, alias="X-Master-Password"),
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """Change a user's role. Admin JWT + master password required."""
    _verify_master(master_password)

    if payload.role not in ("admin", "analyst", "viewer"):
        raise HTTPException(status_code=400, detail="Invalid role")

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Prevent demoting yourself
    if user.id == current_user.id and payload.role != "admin":
        raise HTTPException(status_code=400, detail="Cannot demote yourself")

    old_role = user.role
    user.role = payload.role
    await db.commit()
    await db.refresh(user)
    from app.services.audit import audit
    await audit(db, current_user.username, "admin.role_change", f"user:{user.username}", "ok",
                {"from": old_role, "to": payload.role})
    logger.info("Admin %s changed user %s role to %s", current_user.username, user.username, payload.role)
    return user


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: int,
    master_password: Optional[str] = Header(None, alias="X-Master-Password"),
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """Delete a user. Admin JWT + master password required."""
    _verify_master(master_password)

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")

    await db.delete(user)
    await db.commit()
    from app.services.audit import audit
    await audit(db, current_user.username, "admin.user_delete", f"user:{user.username}", "ok")
    logger.info("Admin %s deleted user %s", current_user.username, user.username)
    return {"ok": True, "deleted": user.username}


@router.post("/change-master-password")
async def change_master_password(
    payload: ChangeMasterRequest,
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """
    Change the master password. Stores the new bcrypt hash in the
    MasterConfig table so it survives restarts without editing .env.
    """
    # Verify current master password first
    if not verify_password(payload.current_master_password, settings.MASTER_PASSWORD_HASH):
        raise HTTPException(status_code=403, detail="Current master password is incorrect")

    if len(payload.new_master_password) < 8:
        raise HTTPException(status_code=400, detail="New master password must be at least 8 characters")

    new_hash = hash_password(payload.new_master_password)

    # Persist in MasterConfig table
    from app.models.master_config import MasterConfig
    result = await db.execute(select(MasterConfig).where(MasterConfig.key == "master_password_hash"))
    config = result.scalar_one_or_none()
    if config:
        config.value = new_hash
    else:
        db.add(MasterConfig(key="master_password_hash", value=new_hash))
    await db.commit()

    # Update in-memory settings so it takes effect immediately
    settings.MASTER_PASSWORD_HASH = new_hash
    logger.info("Admin %s changed master password", current_user.username)
    return {"ok": True, "message": "Master password updated"}