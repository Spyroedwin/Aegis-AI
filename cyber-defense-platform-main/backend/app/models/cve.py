from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.sql import func
from app.db.database import Base

class CVE(Base):
    __tablename__ = "cves"

    id              = Column(Integer, primary_key=True, index=True)
    cve_id          = Column(String, unique=True, nullable=False)
    severity        = Column(String, nullable=False)
    component       = Column(String, nullable=False)
    current_version = Column(String, nullable=True)
    fix_version     = Column(String, nullable=True)
    patchable       = Column(Boolean, default=False)
    created_at      = Column(DateTime(timezone=True), server_default=func.now())
