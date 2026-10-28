# app/models/master_config.py
from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.sql import func
from app.db.database import Base


class MasterConfig(Base):
    __tablename__ = "master_config"

    id    = Column(Integer, primary_key=True, index=True)
    key   = Column(String, unique=True, nullable=False, index=True)
    value = Column(String, nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), server_default=func.now())