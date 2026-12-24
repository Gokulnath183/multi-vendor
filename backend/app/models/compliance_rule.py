"""Compliance Rule ORM model."""

from sqlalchemy import Boolean, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class ComplianceRule(Base):
    __tablename__ = "compliance_rules"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)  # e.g., NET-001
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    vendor_applicability: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # CRITICAL | HIGH | MEDIUM | LOW
    compliance_reference: Mapped[str] = mapped_column(String(255), nullable=False)
    evaluation_logic: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    implementation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="implemented")  # implemented | planned
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
