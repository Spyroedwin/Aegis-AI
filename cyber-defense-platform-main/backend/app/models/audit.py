from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.sql import func
from app.db.database import Base


class AuditLog(Base):
    """Append-only, hash-chained audit trail. Each row's hash covers its content AND
    the previous row's hash, so editing or deleting any past row breaks verification."""
    __tablename__ = "audit_log"

    id         = Column(Integer, primary_key=True, index=True)
    ts         = Column(String, nullable=False)          # ISO-8601 UTC, fixed at write time
    actor      = Column(String, index=True, nullable=False)
    event      = Column(String, index=True, nullable=False)
    target     = Column(String, nullable=True)
    outcome    = Column(String, nullable=True)           # ok | denied | failed
    detail     = Column(Text, nullable=True)             # JSON
    request_hash = Column(String, nullable=True)
    prev_hash  = Column(String, nullable=False)
    hash       = Column(String, nullable=False, unique=True)
