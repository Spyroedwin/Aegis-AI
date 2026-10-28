from pydantic import BaseModel, model_validator
from typing import Optional, List, Any
from datetime import datetime
import json

class IncidentCreate(BaseModel):
    title: str
    severity: str
    alert_ids: Optional[List[int]] = []

class IncidentResponse(BaseModel):
    id: int
    title: str
    status: str
    severity: str
    alert_ids: List[int]
    created_at: datetime

    @model_validator(mode='before')
    @classmethod
    def parse_alert_ids(cls, data: Any) -> Any:
        # Handle ORM objects
        if hasattr(data, 'alert_ids'):
            raw = data.alert_ids
            if isinstance(raw, str):
                try:
                    data.alert_ids = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    data.alert_ids = []
        # Handle dicts
        elif isinstance(data, dict) and isinstance(data.get('alert_ids'), str):
            try:
                data['alert_ids'] = json.loads(data['alert_ids'])
            except (json.JSONDecodeError, TypeError):
                data['alert_ids'] = []
        return data

    class Config:
        from_attributes = True

class IncidentListResponse(BaseModel):
    data: List[IncidentResponse]
    total: int
    page: int
    pages: int