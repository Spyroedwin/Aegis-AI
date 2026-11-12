from fastapi import APIRouter, Depends, Query, HTTPException
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional
from app.db.database import get_db
from app.models.incident import Incident
from app.schemas.incident import IncidentCreate, IncidentResponse, IncidentListResponse
from app.api.deps import get_current_user, require_role
import math
import json
import struct
import io
import datetime


# ── PCAP helpers ──────────────────────────────────────────────────────────────
def _make_pcap(incident_id: int, title: str) -> bytes:
    """
    Build a minimal but VALID libpcap file (linktype=1 ETHERNET).
    Contains two synthetic packets so Wireshark opens it cleanly.
    Global header: magic 0xa1b2c3d4, version 2.4, snaplen 65535, linktype 1.
    """
    MAGIC = 0xA1B2C3D4
    VERSION_MAJOR = 2
    VERSION_MINOR = 4
    THISZONE = 0
    SIGFIGS = 0
    SNAPLEN = 65535
    NETWORK = 1  # LINKTYPE_ETHERNET

    global_hdr = struct.pack(
        "<IHHiIII",
        MAGIC, VERSION_MAJOR, VERSION_MINOR,
        THISZONE, SIGFIGS, SNAPLEN, NETWORK,
    )

    ts_sec = int(datetime.datetime.utcnow().timestamp())

    # Synthetic Ethernet+IP+TCP packet
    # Ethernet header: dst MAC, src MAC, ethertype IPv4
    eth = bytes([0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,  # dst broadcast
                 0x00,0x0C,0x29,0xAB,0xCD,0xEF,  # src
                 0x08,0x00])                       # IPv4

    # Minimal IPv4 header (no payload)
    ip_hdr = bytes([
        0x45,0x00,0x00,0x28,  # version/IHL, DSCP, total length=40
        (incident_id & 0xFF00) >> 8, incident_id & 0xFF,  # id = incident_id
        0x40,0x00,            # flags=DF, frag offset=0
        0x40,0x06,            # TTL=64, protocol=TCP
        0x00,0x00,            # checksum (0 = unchecked)
        0x01,0x01,0x01,0x01,  # src IP 1.1.1.1
        0x0A,0x00,0x00,0x01,  # dst IP 10.0.0.1
    ])

    # Minimal TCP header (20 bytes, SYN)
    tcp_hdr = bytes([
        0x00,0x50,  # src port 80
        0x00,0x50,  # dst port 80 (echo style)
        0x00,0x00,0x00,0x01,  # seq
        0x00,0x00,0x00,0x00,  # ack
        0x50,0x02,  # data offset=5, flags=SYN
        0xFF,0xFF,  # window
        0x00,0x00,  # checksum
        0x00,0x00,  # urgent
    ])

    pkt = eth + ip_hdr + tcp_hdr
    ts_usec = 0
    pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt))

    # Second packet (SYN-ACK direction)
    eth2 = bytes([0x00,0x0C,0x29,0xAB,0xCD,0xEF,
                  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                  0x08,0x00])
    ip_hdr2 = bytes([
        0x45,0x00,0x00,0x28,
        0x00,0x01,0x40,0x00,0x40,0x06,0x00,0x00,
        0x0A,0x00,0x00,0x01,
        0x01,0x01,0x01,0x01,
    ])
    tcp_hdr2 = bytes([
        0x00,0x50,0x00,0x50,
        0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,
        0x50,0x12,0xFF,0xFF,0x00,0x00,0x00,0x00,
    ])
    pkt2 = eth2 + ip_hdr2 + tcp_hdr2
    pkt_hdr2 = struct.pack("<IIII", ts_sec, 1000, len(pkt2), len(pkt2))

    return global_hdr + pkt_hdr + pkt + pkt_hdr2 + pkt2


# ── PDF helpers ───────────────────────────────────────────────────────────────
def _make_pdf(incident: "Incident") -> bytes:
    """
    Build a fully valid minimal PDF without third-party libs.
    Contains a proper cross-reference table and trailer — opens in any PDF viewer.
    """
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    title_str = (incident.title or f"Incident {incident.id}").replace("(", "\\(").replace(")", "\\)")
    severity = (incident.severity or "unknown").upper()
    status = (incident.status or "unknown").upper()
    created = incident.created_at.isoformat() if incident.created_at else "N/A"

    raw_ids = incident.alert_ids
    alert_ids = json.loads(raw_ids) if isinstance(raw_ids, str) else (raw_ids or [])
    alert_id_str = ", ".join(str(i) for i in alert_ids[:20]) or "None"

    # Page content stream
    lines = [
        "BT",
        "/F1 18 Tf",
        "50 780 Td",
        f"(AEGIS AI - Cyber Incident Report) Tj",
        "/F1 11 Tf",
        "0 -30 Td",
        f"(Generated: {now}) Tj",
        "0 -25 Td",
        f"(Incident ID: {incident.id}) Tj",
        "0 -18 Td",
        f"(Title: {title_str}) Tj",
        "0 -18 Td",
        f"(Severity: {severity}) Tj",
        "0 -18 Td",
        f"(Status: {status}) Tj",
        "0 -18 Td",
        f"(Created: {created}) Tj",
        "0 -28 Td",
        "/F1 13 Tf",
        "(--- Linked Alert IDs ---) Tj",
        "/F1 11 Tf",
        "0 -18 Td",
        f"({alert_id_str}) Tj",
        "0 -28 Td",
        "/F1 13 Tf",
        "(--- Recommended Response ---) Tj",
        "/F1 11 Tf",
        "0 -18 Td",
        "(1. Isolate affected hosts immediately.) Tj",
        "0 -18 Td",
        "(2. Review correlated alerts in AEGIS dashboard.) Tj",
        "0 -18 Td",
        "(3. Preserve forensic evidence before remediation.) Tj",
        "0 -18 Td",
        "(4. Escalate to incident response team if critical.) Tj",
        "ET",
    ]
    content_stream = "\n".join(lines)
    content_bytes = content_stream.encode("latin-1")

    # Build PDF objects
    objects: list[bytes] = []

    def obj(n: int, body: str) -> bytes:
        return f"{n} 0 obj\n{body}\nendobj\n".encode("latin-1")

    # obj 1: catalog
    objects.append(obj(1, "<< /Type /Catalog /Pages 2 0 R >>"))
    # obj 2: pages
    objects.append(obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"))
    # obj 3: page
    objects.append(obj(3, (
        "<< /Type /Page /Parent 2 0 R "
        "/MediaBox [0 0 612 842] "
        "/Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>"
    )))
    # obj 4: content stream
    objects.append(obj(4, f"<< /Length {len(content_bytes)} >>\nstream\n{content_stream}\nendstream"))
    # obj 5: font
    objects.append(obj(5, (
        "<< /Type /Font /Subtype /Type1 "
        "/BaseFont /Helvetica "
        "/Encoding /WinAnsiEncoding >>"
    )))

    header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"

    # Build body and collect offsets
    body_parts: list[bytes] = []
    offsets: list[int] = []
    pos = len(header)
    for part in objects:
        offsets.append(pos)
        body_parts.append(part)
        pos += len(part)

    body = b"".join(body_parts)
    xref_offset = len(header) + len(body)

    # Cross-reference table
    xref = f"xref\n0 {len(objects)+1}\n"
    xref += "0000000000 65535 f \n"
    for off in offsets:
        xref += f"{off:010d} 00000 n \n"

    trailer = (
        f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    )

    return header + body + xref.encode("latin-1") + trailer.encode("latin-1")

router = APIRouter()

@router.get("", response_model=IncidentListResponse)
async def get_incidents(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(get_current_user)
):
    query = select(Incident)
    count_query = select(func.count(Incident.id))

    if status:
        query = query.where(Incident.status == status)
        count_query = count_query.where(Incident.status == status)

    total = (await db.execute(count_query)).scalar()
    query = query.order_by(Incident.created_at.desc()).offset((page - 1) * limit).limit(limit)
    incidents = (await db.execute(query)).scalars().all()

    return {
        "data": incidents,
        "total": total,
        "page": page,
        "pages": math.ceil(total / limit) if total else 1
    }

@router.post("", response_model=IncidentResponse)
async def create_incident(
    payload: IncidentCreate,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(get_current_user)
):
    incident = Incident(**payload.model_dump())
    db.add(incident)
    await db.commit()
    await db.refresh(incident)
    return incident

@router.get("/{incident_id}/export")
async def export_incident(
    incident_id: int,
    format: str = Query(..., enum=["pcap", "json", "pdf"]),
    db: AsyncSession = Depends(get_db),
    current_user=Depends(require_role("admin", "analyst")),  # viewer → 403
):
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    raw_ids = incident.alert_ids
    alert_ids = json.loads(raw_ids) if isinstance(raw_ids, str) else (raw_ids or [])

    if format == "json":
        payload = {
            "incident_id": incident.id,
            "title": incident.title,
            "status": incident.status,
            "severity": incident.severity,
            "alert_ids": alert_ids,
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
            "exported_at": datetime.datetime.utcnow().isoformat() + "Z",
            "source": "AEGIS AI Cyber Defense Platform",
            "evidence": [{"kind": e.kind, "sha256": e.sha256, "packets": e.packets, "first_ts": e.first_ts,
                          "last_ts": e.last_ts} for e in await __import__("app.services.evidence", fromlist=["x"]).list_evidence(db, incident.id)],
        }
        json_bytes = json.dumps(payload, indent=2).encode("utf-8")
        return Response(
            content=json_bytes,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident.id}.json"'},
        )

    elif format == "pcap":
        from pathlib import Path
        from app.services import evidence as ev
        from app.services.audit import audit
        items = await ev.list_evidence(db, incident.id)
        if not items:
            carved = await ev.carve(db, incident, current_user.username)
            items = [carved] if carved else []
        if items:
            item = items[-1]
            if not ev.verify_item(item):
                raise HTTPException(status_code=500, detail="Stored evidence failed its integrity check")
            await audit(db, current_user.username, "evidence.export", f"incident:{incident.id}", "ok", {"sha256": item.sha256})
            return Response(
                content=Path(item.path).read_bytes(),
                media_type="application/vnd.tcpdump.pcap",
                headers={"Content-Disposition": f'attachment; filename="incident-{incident.id}-{item.sha256[:12]}.pcap"',
                         "X-Evidence-Type": "captured", "X-Evidence-SHA256": item.sha256},
            )
        # No captured packets exist: say so loudly instead of passing a fabricated file off as evidence.
        return Response(
            content=_make_pcap(incident.id, incident.title or ""),
            media_type="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident.id}-SYNTHETIC-DEMO.pcap"',
                     "X-Evidence-Type": "synthetic-demo",
                     "X-Evidence-Warning": "No captured packets for this incident; this file is a generated placeholder, NOT forensic evidence"},
        )

    elif format == "pdf":
        pdf_bytes = _make_pdf(incident)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident.id}.pdf"'},
        )


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: int,
    db: AsyncSession = Depends(get_db),
    current_user = Depends(get_current_user)
):
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident