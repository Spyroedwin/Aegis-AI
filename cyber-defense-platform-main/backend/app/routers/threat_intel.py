"""
GET /v1/threat-intel
Aggregates IOCs from VirusTotal, AbuseIPDB, and Shodan.
Results are cached in-process for 1 hour.
Async version — compatible with AsyncSession codebase.

Environment variables (optional — sources are skipped if keys missing):
  VT_API_KEY       — VirusTotal v3 API key
  ABUSEIPDB_KEY    — AbuseIPDB v2 API key
  SHODAN_API_KEY   — Shodan API key
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.api.deps import get_current_user as require_any_role
from app.db.database import get_db
from app.models.alert import Alert
from app.core.config import settings

router = APIRouter()

_CACHE_TTL  = 3600
_cache: dict[str, Any] = {}

# FIX 7: Read from settings first (VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY / SHODAN_API_KEY).
# Fall back to legacy env var names (VT_API_KEY / ABUSEIPDB_KEY) used by old .env files.
# Shodan name matches in both, kept unchanged.
VT_KEY     = settings.VIRUSTOTAL_API_KEY or os.getenv("VT_API_KEY", "")
ABUSE_KEY  = settings.ABUSEIPDB_API_KEY  or os.getenv("ABUSEIPDB_KEY", "")
SHODAN_KEY = settings.SHODAN_API_KEY     or os.getenv("SHODAN_API_KEY", "")


def _cache_get(key: str) -> list | None:
    entry = _cache.get(key)
    if entry and (time.time() - entry["ts"]) < _CACHE_TTL:
        return entry["data"]
    return None


def _cache_set(key: str, data: list) -> None:
    _cache[key] = {"data": data, "ts": time.time()}


async def _vt_fetch(client: httpx.AsyncClient) -> list[dict]:
    if not VT_KEY:
        return []
    try:
        r = await client.get(
            "https://www.virustotal.com/api/v3/ip_addresses",
            headers={"x-apikey": VT_KEY},
            params={"filter": "last_analysis_stats.malicious:10+", "limit": 10},
            timeout=8,
        )
        if r.status_code != 200:
            return []
        result = []
        for item in r.json().get("data", []):
            attrs  = item.get("attributes", {})
            stats  = attrs.get("last_analysis_stats", {})
            mal    = stats.get("malicious", 0)
            total  = sum(stats.values()) or 1
            result.append({
                "ioc":          item.get("id", ""),
                "ioc_type":     "ip",
                "source":       "virustotal",
                "threat_score": min(100, int((mal / total) * 100)),
                "tags":         attrs.get("tags", []),
                "fetched_at":   attrs.get("last_modification_date", ""),
            })
        return result
    except Exception:
        return []


async def _abuse_fetch(client: httpx.AsyncClient) -> list[dict]:
    if not ABUSE_KEY:
        return []
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"confidenceMinimum": 90, "limit": 25},
            timeout=8,
        )
        if r.status_code != 200:
            return []
        return [{
            "ioc":          item.get("ipAddress", ""),
            "ioc_type":     "ip",
            "source":       "abuseipdb",
            "threat_score": min(100, item.get("abuseConfidenceScore", 0)),
            "tags":         [item.get("countryCode", ""), "abuse"],
            "fetched_at":   item.get("lastReportedAt", ""),
        } for item in r.json().get("data", [])]
    except Exception:
        return []


async def _shodan_fetch(client: httpx.AsyncClient) -> list[dict]:
    if not SHODAN_KEY:
        return []
    try:
        r = await client.get(
            "https://api.shodan.io/shodan/alert",
            params={"key": SHODAN_KEY},
            timeout=8,
        )
        if r.status_code != 200:
            return []
        items  = r.json() if isinstance(r.json(), list) else []
        result = []
        for item in items[:15]:
            for ip in item.get("matches", [])[:3]:
                result.append({
                    "ioc":          ip.get("ip_str", ""),
                    "ioc_type":     "ip",
                    "source":       "shodan",
                    "threat_score": 70,
                    "tags":         ip.get("tags", []) or ["shodan"],
                    "fetched_at":   ip.get("timestamp", ""),
                })
        return result
    except Exception:
        return []


async def _aggregate_all() -> list[dict]:
    async with httpx.AsyncClient() as client:
        vt, abuse, shodan = await asyncio.gather(
            _vt_fetch(client),
            _abuse_fetch(client),
            _shodan_fetch(client),
        )
    seen: set[tuple[str, str]] = set()
    merged = []
    for item in vt + abuse + shodan:
        key = (item["ioc"], item["source"])
        if item["ioc"] and key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


async def _cross_link(items: list[dict], db: AsyncSession) -> list[dict]:
    ip_iocs = [i["ioc"] for i in items if i.get("ioc_type") == "ip" and i["ioc"]]
    if not ip_iocs:
        for item in items:
            item["seen_in_alerts"] = []
        return items

    result = await db.execute(
        select(Alert.id, Alert.src_ip, Alert.dst_ip).where(
            (Alert.src_ip.in_(ip_iocs)) | (Alert.dst_ip.in_(ip_iocs))
        )
    )
    rows = result.all()

    ip_to_ids: dict[str, list[str]] = {}
    for row in rows:
        for field in (row.src_ip, row.dst_ip):
            if field in ip_iocs:
                ip_to_ids.setdefault(field, []).append(str(row.id))

    for item in items:
        item["seen_in_alerts"] = ip_to_ids.get(item["ioc"], [])

    return items


@router.get("/threat-intel")
async def get_threat_intel(
    ioc_type: str | None = Query(None),
    source:   str | None = Query(None),
    page:     int        = Query(1, ge=1),
    limit:    int        = Query(20, ge=1, le=100),
    db:       AsyncSession = Depends(get_db),
    _user=Depends(require_any_role),
):
    cache_key = "threat_intel_all"
    items     = _cache_get(cache_key)

    if items is None:
        items = await _aggregate_all()
        _cache_set(cache_key, items)

    items = await _cross_link(items, db)

    if ioc_type:
        items = [i for i in items if i.get("ioc_type") == ioc_type]
    if source:
        items = [i for i in items if i.get("source") == source]

    items.sort(key=lambda x: x.get("threat_score", 0), reverse=True)

    total    = len(items)
    start    = (page - 1) * limit
    page_data = items[start: start + limit]

    return {
        "data":  page_data,
        "total": total,
        "page":  page,
        "pages": max(1, -(-total // limit)),
    }
