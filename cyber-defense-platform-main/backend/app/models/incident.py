from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.sql import func
from app.db.database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id          = Column(Integer, primary_key=True, index=True)
    title       = Column(String, nullable=False)
    status      = Column(String, default="open")   # open / investigating / resolved so we hope
    severity    = Column(String, nullable=False)
    alert_ids   = Column(JSON, default=list)
    created_at  = Column(DateTime(timezone=True), server_default=func.now())
    updated_at  = Column(DateTime(timezone=True), onupdate=func.now())
