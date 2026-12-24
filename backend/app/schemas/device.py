"""Device Pydantic schemas."""

import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

VendorType = Literal["cisco_ios", "fortinet_fortigate"]
DeviceStatus = Literal["active", "pending_audit", "inactive"]


class DeviceBase(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    vendor: VendorType
    device_type: str = Field(min_length=2, max_length=60)
    management_ip: str = Field(min_length=3, max_length=64)
    location: str = Field(default="HQ Data Center", min_length=2, max_length=120)
    status: DeviceStatus = "active"
    description: str | None = Field(default=None, max_length=500)

    @field_validator("management_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        cleaned = value.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError("Management IP must be a valid IPv4 or IPv6 address.") from exc
        return cleaned


class DeviceCreate(DeviceBase):
    pass


class DeviceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    vendor: VendorType | None = None
    device_type: str | None = Field(default=None, min_length=2, max_length=60)
    management_ip: str | None = Field(default=None, min_length=3, max_length=64)
    location: str | None = Field(default=None, min_length=2, max_length=120)
    status: DeviceStatus | None = None
    description: str | None = Field(default=None, max_length=500)

    @field_validator("management_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError("Management IP must be a valid IPv4 or IPv6 address.") from exc
        return cleaned


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    vendor: str
    device_type: str
    management_ip: str
    location: str
    status: str
    description: str | None
    last_audit_date: datetime | None
    created_at: datetime
    updated_at: datetime
    configuration_count: int = 0
    latest_config_id: str | None = None
    latest_config_filename: str | None = None
    latest_compliance: float | None = None
    latest_risk_score: float | None = None
