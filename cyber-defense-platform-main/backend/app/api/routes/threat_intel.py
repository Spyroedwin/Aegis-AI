from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Optional
from app.db.database import get_db
from app.api.deps import get_current_user
import httpx

router = APIRouter()

# Mock threat intel data for now (replace with real API keys later)
MOCK_INTEL = [
    {"ioc": "185.220.101.45", "ioc_type": "ip", "source": "AbuseIPDB", "threat_score": 95, "tags": ["tor", "scanner"], "seen_in_alerts": True},
    {"ioc": "malware.evil.com", "ioc_type": "domain", "source": "VirusTotal", "threat_score": 88, "tags": ["malware", "c2"], "seen_in_alerts": False},
    {"ioc": "10.0.2.15", "ioc_type": "ip", "source": "Internal", "threat_score": 72, "tags": ["brute_force", "scanner"], "seen_in_alerts": True},
    {"ioc": "CVE-2024-1234", "ioc_type": "cve", "source": "NVD", "threat_score": 91, "tags": ["critical", "rce"], "seen_in_alerts": False},
]

@router.get("")
async def get_threat_intel(
    ioc_type: Optional[str] = None,
    source: Optional[str] = None,
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    current_user = Depends(get_current_user)
):
    data = MOCK_INTEL
    if ioc_type:
        data = [d for d in data if d["ioc_type"] == ioc_type]
    if source:
        data = [d for d in data if d["source"] == source]

    return {
        "data": data,
        "total": len(data),
        "page": page,
        "pages": 1
    }
