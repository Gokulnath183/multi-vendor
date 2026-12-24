"""AI Recommendation ORM model."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AIRecommendation(Base):
    __tablename__ = "ai_recommendations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    audit_id: Mapped[str] = mapped_column(String(36), ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("security_findings.id", ondelete="CASCADE"), nullable=True, index=True)
    recommendation_type: Mapped[str] = mapped_column(String(32), nullable=False)  # finding_explanation | audit_summary
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="deterministic_fallback")  # gemini | deterministic_fallback
    model_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    business_impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    remediation_steps: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    config_improvement: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    audit = relationship("AuditSession", back_populates="ai_recommendations")
    finding = relationship("SecurityFinding", back_populates="ai_recommendations")
