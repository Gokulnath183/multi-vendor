"""Configuration upload, vendor detection, preview, and normalized JSON endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.models.configuration import UploadedConfiguration
from app.models.device import Device
from app.models.user import User
from app.parsers import detect_vendor, parse_configuration
from app.schemas.configuration import ConfigurationDetail, ConfigurationSummary
from app.services.file_service import save_validated_config_upload

router = APIRouter(prefix="/api/configurations", tags=["Configurations"])

_ALLOWED_VENDORS = {"cisco_ios", "fortinet_fortigate"}


def _to_summary(cfg: UploadedConfiguration, db: Session) -> ConfigurationSummary:
    device_name = None
    if cfg.device_id:
        dev = db.query(Device.name).filter(Device.id == cfg.device_id).first()
        device_name = dev[0] if dev else None
    return ConfigurationSummary(
        id=cfg.id,
        device_id=cfg.device_id,
        device_name=device_name,
        original_filename=cfg.original_filename,
        file_size_bytes=cfg.file_size_bytes,
        sha256_hash=cfg.sha256_hash,
        detected_vendor=cfg.detected_vendor,
        vendor=cfg.vendor,
        detection_confidence=cfg.detection_confidence,
        hostname_detected=cfg.hostname_detected,
        line_count=cfg.line_count,
        uploaded_at=cfg.uploaded_at,
    )


@router.post("/upload", response_model=ConfigurationDetail, status_code=status.HTTP_201_CREATED)
async def upload_configuration(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    file: UploadFile = File(...),
    device_id: str | None = Form(default=None),
    vendor_override: str | None = Form(default=None),
) -> ConfigurationDetail:
    if device_id:
        device = db.query(Device).filter(Device.id == device_id).first()
        if not device:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Referenced device not found.")
    else:
        device = None

    stored = await save_validated_config_upload(file)
    detection = detect_vendor(stored.content_text)

    if vendor_override and vendor_override.strip() and vendor_override.strip() != "auto":
        if vendor_override not in _ALLOWED_VENDORS:
            stored.storage_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid vendor override. Use 'cisco_ios' or 'fortinet_fortigate'.",
            )
        final_vendor = vendor_override
        confidence = "manual"
    elif detection.vendor in _ALLOWED_VENDORS:
        final_vendor = detection.vendor
        confidence = detection.confidence
    elif device and device.vendor in _ALLOWED_VENDORS:
        final_vendor = device.vendor
        confidence = "manual"
    else:
        stored.storage_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Unable to confidently detect Cisco IOS or Fortinet FortiGate format. Please select the vendor manually.",
        )

    normalized = parse_configuration(stored.content_text, final_vendor)

    record = UploadedConfiguration(
        device_id=device.id if device else None,
        uploaded_by=current_user.id,
        original_filename=stored.original_filename,
        stored_filename=stored.stored_filename,
        storage_path=str(stored.storage_path),
        file_size_bytes=stored.file_size_bytes,
        sha256_hash=stored.sha256_hash,
        detected_vendor=detection.vendor,
        vendor=final_vendor,
        detection_confidence=confidence,
        hostname_detected=normalized.hostname,
        normalized_json=normalized.model_dump(),
        preview_text=stored.preview_text,
        line_count=stored.line_count,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    summary = _to_summary(record, db)
    return ConfigurationDetail(**summary.model_dump(), preview_text=record.preview_text, normalized_json=record.normalized_json)


@router.get("", response_model=list[ConfigurationSummary])
def list_configurations(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> list[ConfigurationSummary]:
    rows = db.query(UploadedConfiguration).order_by(UploadedConfiguration.uploaded_at.desc()).all()
    return [_to_summary(r, db) for r in rows]


@router.get("/{config_id}", response_model=ConfigurationDetail)
def get_configuration(
    config_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> ConfigurationDetail:
    record = db.query(UploadedConfiguration).filter(UploadedConfiguration.id == config_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Configuration not found.")
    summary = _to_summary(record, db)
    return ConfigurationDetail(**summary.model_dump(), preview_text=record.preview_text, normalized_json=record.normalized_json)
