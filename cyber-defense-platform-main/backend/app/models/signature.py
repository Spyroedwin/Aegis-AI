from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.sql import func
from app.db.database import Base


class Signature(Base):
    __tablename__ = "signatures"

    id             = Column(Integer, primary_key=True, index=True)
    rule           = Column(String, nullable=False)
    # pending -> (validation) -> approve -> canary -> active | rolled_back ; rejected ; validation_failed
    status         = Column(String, default="pending", index=True)
    generated_from = Column(String, nullable=True)
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
    # lifecycle / provenance (added by app.db.migrate on existing databases)
    sid            = Column(Integer, nullable=True, index=True)
    version        = Column(Integer, nullable=True)
    origin         = Column(String, nullable=True)        # evidence | llm | template
    rule_sha256    = Column(String, nullable=True)        # hash of the rule body without sid/rev (dedup + rejected memory)
    incident_id    = Column(Integer, nullable=True)
    validation     = Column(Text, nullable=True)          # JSON report
    provenance     = Column(Text, nullable=True)          # JSON chain: evidence -> candidate -> validation -> approval -> deployment -> outcome
    approved_by    = Column(String, nullable=True)
    deployed_at    = Column(DateTime(timezone=True), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)
    status_reason  = Column(String, nullable=True)        # rejection / rollback reason
