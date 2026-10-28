from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.sql import func
from app.db.database import Base

class Signature(Base):
    __tablename__ = "signatures"

    id             = Column(Integer, primary_key=True, index=True)
    rule           = Column(String, nullable=False)
    status         = Column(String, default="pending")  # pending / active / rejected
    generated_from = Column(String, nullable=True)
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
