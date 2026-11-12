from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.db.database import get_db
from app.models.user import User
from app.schemas.user import Token, LoginRequest, UserCreate, UserResponse
from app.core.security import verify_password, hash_password, create_access_token, create_reset_token, verify_reset_token
from app.core.email import send_password_reset_email
from app.api.deps import get_current_user
from pydantic import BaseModel, EmailStr
import logging
from app.core import ratelimit
from app.services.audit import audit

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/login", response_model=Token)
async def login(payload: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    try:
        ratelimit.check(payload.username, ip)
    except HTTPException:
        await audit(db, payload.username, "auth.login", ip, "denied", {"reason": "rate limited"})
        raise
    result = await db.execute(select(User).where(User.username == payload.username))
    user = result.scalar_one_or_none()
    if not user or not verify_password(payload.password, user.hashed_password):
        ratelimit.failure(payload.username, ip)
        await audit(db, payload.username, "auth.login", ip, "failed", {"reason": "invalid credentials"})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    ratelimit.success(payload.username, ip)
    await audit(db, user.username, "auth.login", ip, "ok", {"role": user.role})
    token = create_access_token({"sub": user.username, "role": user.role})
    return {"token": token, "user": user}


@router.post("/refresh", response_model=Token)
async def refresh(current_user: User = Depends(get_current_user)):
    token = create_access_token({"sub": current_user.username, "role": current_user.role})
    return {"token": token, "user": current_user}


@router.post("/register", response_model=UserResponse)
async def register(payload: UserCreate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == payload.username))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Username already exists")
    # Also check email uniqueness
    result2 = await db.execute(select(User).where(User.email == payload.email))
    if result2.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")
    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role="viewer",  # privilege changes go through PATCH /admin/users/{id}/role only
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


# ── FORGOT / RESET PASSWORD ──────────────────────────────────

class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


@router.post("/forgot-password", status_code=200)
async def forgot_password(
    payload: ForgotPasswordRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    """
    Always returns 200 to prevent account enumeration.
    If the email exists, sends a real password reset email via Resend.
    """
    result = await db.execute(select(User).where(User.email == payload.email))
    user = result.scalar_one_or_none()

    if user:
        reset_token = create_reset_token({"sub": user.username, "email": user.email})
        # Send email in the background so the response is instant
        background_tasks.add_task(
            send_password_reset_email, user.email, reset_token
        )
        logger.info("Password reset email queued for %s", user.email)

    return {"message": "If that email exists, a reset link has been sent."}


@router.post("/reset-password", status_code=200)
async def reset_password(payload: ResetPasswordRequest, db: AsyncSession = Depends(get_db)):
    claims = verify_reset_token(payload.token)
    if not claims:
        raise HTTPException(status_code=400, detail="Reset token is invalid or expired")

    result = await db.execute(select(User).where(User.username == claims["sub"]))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if len(payload.new_password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")

    user.hashed_password = hash_password(payload.new_password)
    await db.commit()
    return {"message": "Password updated successfully"}