"""Audit Session ORM model."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditSession(Base):
    __tablename__ = "audit_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    device_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    configuration_id: Mapped[str] = mapped_column(String(36), ForeignKey("uploaded_configurations.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    vendor: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    hostname: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    compliance_percentage: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_rating: Mapped[str] = mapped_column(String(20), nullable=False, default="LOW")  # CRITICAL | HIGH | MEDIUM | LOW
    risk_breakdown: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    total_rules: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    passed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unknown_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    na_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_summary_source: Mapped[str | None] = mapped_column(String(32), nullable=True)  # gemini | deterministic_fallback
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    device = relationship("Device", back_populates="audits")
    configuration = relationship("UploadedConfiguration", back_populates="audits")
    triggered_by_user = relationship("User", back_populates="audits")
    findings = relationship("SecurityFinding", back_populates="audit", cascade="all, delete-orphan")
    reports = relationship("GeneratedReport", back_populates="audit", cascade="all, delete-orphan")
    ai_recommendations = relationship("AIRecommendation", back_populates="audit", cascade="all, delete-orphan")
