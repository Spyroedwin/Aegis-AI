from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.sql import func
from app.db.database import Base


class EvidenceItem(Base):
    """A stored forensic artefact (original PCAP, carved PCAP, ...) with integrity hash."""
    __tablename__ = "evidence_items"

    id           = Column(Integer, primary_key=True, index=True)
    incident_id  = Column(Integer, index=True, nullable=False)
    kind         = Column(String, nullable=False)        # uploaded_pcap | carved_pcap
    path         = Column(String, nullable=False)
    sha256       = Column(String, index=True, nullable=False)
    size_bytes   = Column(Integer, nullable=False)
    packets      = Column(Integer, nullable=True)
    first_ts     = Column(String, nullable=True)         # ISO-8601 UTC of first packet
    last_ts      = Column(String, nullable=True)
    source       = Column(String, nullable=True)         # who/what produced it
    note         = Column(Text, nullable=True)
    created_at   = Column(DateTime(timezone=True), server_default=func.now())
