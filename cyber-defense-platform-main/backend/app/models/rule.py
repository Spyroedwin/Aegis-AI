from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.sql import func
from app.db.database import Base

class Rule(Base):
    __tablename__ = "rules"

    id             = Column(Integer, primary_key=True, index=True)
    name           = Column(String, nullable=False)
    trigger_type   = Column(String, nullable=False)
    action         = Column(String, nullable=False)
    enabled        = Column(Boolean, default=True)
    require_hitl   = Column(Boolean, default=True)
    auto_generated = Column(Boolean, default=False)
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
