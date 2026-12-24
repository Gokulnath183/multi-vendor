"""Uploaded configuration Pydantic schemas."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict


class ConfigurationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_id: str | None
    device_name: str | None = None
    original_filename: str
    file_size_bytes: int
    sha256_hash: str
    detected_vendor: str
    vendor: str
    detection_confidence: str
    hostname_detected: str | None
    line_count: int
    uploaded_at: datetime


class ConfigurationDetail(ConfigurationSummary):
    preview_text: str
    normalized_json: dict | None = None
