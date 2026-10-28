from pydantic import BaseModel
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

class AlertCreate(AlertBase):
    raw_log: Optional[str] = None

class AlertResponse(AlertBase):
    id: int
    timestamp: datetime
    is_resolved: bool
    created_at: datetime

    class Config:
        from_attributes = True

class AlertListResponse(BaseModel):
    data: List[AlertResponse]
    total: int
    page: int
    pages: int
