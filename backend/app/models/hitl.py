from sqlalchemy import Column, Integer, String, Float, DateTime, Text
from sqlalchemy.sql import func
from app.db.database import Base

class HITLAction(Base):
    __tablename__ = "hitl_actions"

    id           = Column(Integer, primary_key=True, index=True)
    action       = Column(String, nullable=False)
    target       = Column(String, nullable=False)
    risk_score   = Column(Float, default=0.0)
    triggered_by = Column(String, nullable=False)
    # pending → executing → done | failed | unblocked
    # pending → cancelled (denied)
    status       = Column(String, default="pending")
    approved_by  = Column(String, nullable=True)
    denied_by    = Column(String, nullable=True)
    reason       = Column(String, nullable=True)
    expires_at   = Column(DateTime(timezone=True), nullable=False)
    created_at   = Column(DateTime(timezone=True), server_default=func.now())
    # JSON string: RL state key, attack_type, severity at decision time (for the feedback loop)
    context      = Column(Text, nullable=True)
