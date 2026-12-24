"""Uploaded network configuration ORM model."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UploadedConfiguration(Base):
    __tablename__ = "uploaded_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    device_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    uploaded_by: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detected_vendor: Mapped[str] = mapped_column(String(40), nullable=False)
    vendor: Mapped[str] = mapped_column(String(40), nullable=False, index=True)  # manual override or detected
    detection_confidence: Mapped[str] = mapped_column(String(20), nullable=False, default="low")  # high | medium | low | manual
    hostname_detected: Mapped[str | None] = mapped_column(String(120), nullable=True)
    normalized_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    preview_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    line_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    device = relationship("Device", back_populates="configurations")
    uploaded_by_user = relationship("User", back_populates="configurations")
    audits = relationship("AuditSession", back_populates="configuration", cascade="all, delete-orphan")
