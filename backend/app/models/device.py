"""Network Device ORM model."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    vendor: Mapped[str] = mapped_column(String(40), index=True, nullable=False)  # cisco_ios | fortinet_fortigate
    device_type: Mapped[str] = mapped_column(String(60), nullable=False)  # Router | Switch | Firewall
    management_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    location: Mapped[str] = mapped_column(String(120), nullable=False, default="HQ Data Center")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")  # active | pending_audit | inactive
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_audit_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    configurations = relationship(
        "UploadedConfiguration",
        back_populates="device",
        cascade="all, delete-orphan",
        order_by="desc(UploadedConfiguration.uploaded_at)",
    )
    audits = relationship(
        "AuditSession",
        back_populates="device",
        cascade="all, delete-orphan",
        order_by="desc(AuditSession.created_at)",
    )
