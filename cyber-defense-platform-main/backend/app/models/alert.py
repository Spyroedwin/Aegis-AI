from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean
from sqlalchemy.sql import func
from app.db.database import Base

class Alert(Base):
    __tablename__ = "alerts"

    id            = Column(Integer, primary_key=True, index=True)
    timestamp     = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    severity      = Column(String, index=True)
    type          = Column(String, index=True)
    src_ip        = Column(String)
    dst_ip        = Column(String)
    src_port      = Column(Integer, nullable=True)
    dst_port      = Column(Integer, nullable=True)
    confidence    = Column(Float, default=0.0)
    mitre_tactic  = Column(String, nullable=True)
    description   = Column(String, nullable=True)
    raw_log       = Column(String, nullable=True)
    is_resolved   = Column(Boolean, default=False)
    proto         = Column(String, nullable=True)           # tcp / udp / icmp ...
    signature_id  = Column(Integer, nullable=True, index=True)  # Suricata sid that fired (links alerts to deployed rules)
    disposition   = Column(String, nullable=True)           # true_positive | false_positive (analyst verdict)
    disposition_by = Column(String, nullable=True)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())
