"""
GET /incidents/{incident_id}/chain
Returns the attack chain graph in Vis.js node+edge format.
Async version — compatible with AsyncSession codebase.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models import Incident, Alert
from app.db.database import get_db        # was: from app.database import get_db
from app.api.deps import get_current_user # was: from app.auth import require_any_role



router = APIRouter()

_TYPE_COLOUR: dict[str, str] = {
    "brute_force": "#f97316",
    "c2":          "#ef4444",
    "dos":         "#dc2626",
    "insider":     "#a855f7",
    "malware":     "#ef4444",
    "port_scan":   "#3b82f6",
    "anomaly":     "#eab308",
    "honeypot":    "#06b6d4",
    "normal":      "#22c55e",
}

_SEVERITY_BORDER: dict[str, str] = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#eab308",
    "low":      "#22c55e",
}


def _build_graph(alerts: list) -> dict[str, Any]:
    sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    prev_id: int | None = None
    prev_tactic: str | None = None

    for alert in sorted_alerts:
        node_colour   = _TYPE_COLOUR.get(alert.type, "#6b7280")
        border_colour = _SEVERITY_BORDER.get(alert.severity, "#6b7280")
        short_ip      = alert.src_ip.rsplit(".", 1)[-1] if alert.src_ip else "?"
        label         = f"{alert.type}\n{short_ip}"

        nodes.append({
            "id":           alert.id,
            "label":        label,
            "type":         alert.type,
            "severity":     alert.severity,
            "timestamp":    alert.timestamp.isoformat() if hasattr(alert.timestamp, "isoformat") else str(alert.timestamp),
            "src_ip":       alert.src_ip,
            "dst_ip":       alert.dst_ip,
            "confidence":   alert.confidence,
            "mitre_tactic": alert.mitre_tactic,
            "color": {
                "background": node_colour + "33",
                "border":     border_colour,
                "highlight":  {"background": node_colour + "66", "border": border_colour},
            },
            "font": {"color": "#e5e7eb"},
        })

        if prev_id is not None:
            tactic     = alert.mitre_tactic or ""
            edge_label = tactic if tactic and tactic != prev_tactic else ""
            edges.append({
                "from":   prev_id,
                "to":     alert.id,
                "label":  edge_label,
                "arrows": "to",
                "color":  {"color": "#4b5563", "highlight": "#9ca3af"},
                "font":   {"color": "#9ca3af", "size": 10},
            })
            prev_tactic = tactic or prev_tactic

        prev_id = alert.id

    return {"nodes": nodes, "edges": edges}


@router.get("/incidents/{incident_id}/chain")
async def get_incident_chain(
    incident_id: int,
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    result   = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    raw_ids = incident.alert_ids
    if isinstance(raw_ids, str):
        try:
            alert_ids: list[int] = json.loads(raw_ids)
        except (json.JSONDecodeError, TypeError):
            alert_ids = []
    else:
        alert_ids = raw_ids or []

    if not alert_ids:
        return {"nodes": [], "edges": []}

    alerts_result = await db.execute(select(Alert).where(Alert.id.in_(alert_ids)))
    alerts        = alerts_result.scalars().all()
    return _build_graph(alerts)
