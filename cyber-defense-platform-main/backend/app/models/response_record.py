from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text
from sqlalchemy.sql import func
from app.db.database import Base


class ResponseRecord(Base):
    """One executed (or attempted) defensive/pseudo action, with verification and rollback state."""
    __tablename__ = "response_records"

    id           = Column(Integer, primary_key=True, index=True)
    hitl_id      = Column(Integer, index=True, nullable=True)
    action       = Column(String, nullable=False)
    target       = Column(String, index=True, nullable=False)
    mode         = Column(String, nullable=False)          # enforced | dry_run | failed | unsupported
    success      = Column(Boolean, default=False)
    verified     = Column(Boolean, default=False)          # independently re-checked after applying
    approved_by  = Column(String, nullable=True)
    output       = Column(Text, nullable=True)
    executed_at  = Column(DateTime(timezone=True), server_default=func.now())
    expires_at   = Column(DateTime(timezone=True), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)
    rollback_output = Column(Text, nullable=True)
