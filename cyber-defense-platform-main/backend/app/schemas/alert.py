from pydantic import BaseModel, field_validator
from app.ml.features import normalize_type
from typing import Optional, List
from datetime import datetime

class AlertBase(BaseModel):
    severity: str
    type: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    confidence: float = 0.0
    mitre_tactic: Optional[str] = None
    description: Optional[str] = None
    proto: Optional[str] = None
    signature_id: Optional[int] = None

    @field_validator("type", mode="before")
    @classmethod
    def _canonical_type(cls, v):
        return normalize_type(v) if isinstance(v, str) else v

    @field_validator("severity", mode="before")
    @classmethod
    def _canonical_severity(cls, v):
        return v.lower() if isinstance(v, str) else v

class AlertCreate(AlertBase):
    raw_log: Optional[str] = None
    event_time: Optional[datetime] = None   # sensor timestamp; defaults to ingestion time

class AlertResponse(AlertBase):
    id: int
    timestamp: datetime
    is_resolved: bool
    created_at: datetime
    disposition: Optional[str] = None

    class Config:
        from_attributes = True

class AlertListResponse(BaseModel):
    data: List[AlertResponse]
    total: int
    page: int
    pages: int
