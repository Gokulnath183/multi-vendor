"""Security Finding ORM model."""

import uuid

from sqlalchemy import ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    audit_id: Mapped[str] = mapped_column(String(36), ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(40), ForeignKey("compliance_rules.id", ondelete="RESTRICT"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # CRITICAL | HIGH | MEDIUM | LOW
    status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # PASS | FAIL | WARNING | NOT_APPLICABLE | UNKNOWN
    compliance_reference: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    recommended_remediation: Mapped[str] = mapped_column(Text, nullable=False)

    audit = relationship("AuditSession", back_populates="findings")
    rule = relationship("ComplianceRule")
    ai_recommendations = relationship("AIRecommendation", back_populates="finding", cascade="all, delete-orphan")
