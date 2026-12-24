"""Device inventory CRUD endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.models.audit import AuditSession
from app.models.configuration import UploadedConfiguration
from app.models.device import Device
from app.models.user import User
from app.schemas.device import DeviceCreate, DeviceResponse, DeviceUpdate

router = APIRouter(prefix="/api/devices", tags=["Devices"])


def _enrich_device(device: Device, db: Session) -> DeviceResponse:
    configs = (
        db.query(UploadedConfiguration)
        .filter(UploadedConfiguration.device_id == device.id)
        .order_by(UploadedConfiguration.uploaded_at.desc())
        .all()
    )
    latest_audit = (
        db.query(AuditSession)
        .filter(AuditSession.device_id == device.id)
        .order_by(AuditSession.created_at.desc())
        .first()
    )
    return DeviceResponse(
        id=device.id,
        name=device.name,
        vendor=device.vendor,
        device_type=device.device_type,
        management_ip=device.management_ip,
        location=device.location,
        status=device.status,
        description=device.description,
        last_audit_date=device.last_audit_date,
        created_at=device.created_at,
        updated_at=device.updated_at,
        configuration_count=len(configs),
        latest_config_id=configs[0].id if configs else None,
        latest_config_filename=configs[0].original_filename if configs else None,
        latest_compliance=latest_audit.compliance_percentage if latest_audit else None,
        latest_risk_score=latest_audit.risk_score if latest_audit else None,
    )


@router.get("", response_model=list[DeviceResponse])
def list_devices(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
    vendor: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> list[DeviceResponse]:
    q = db.query(Device)
    if vendor:
        q = q.filter(Device.vendor == vendor)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter((Device.name.ilike(term)) | (Device.management_ip.ilike(term)) | (Device.location.ilike(term)))
    devices = q.order_by(Device.created_at.desc()).all()
    return [_enrich_device(d, db) for d in devices]


@router.post("", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
def create_device(
    payload: DeviceCreate,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> DeviceResponse:
    if db.query(Device).filter(Device.name == payload.name.strip()).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device '{payload.name}' already exists.",
        )
    device = Device(**payload.model_dump())
    db.add(device)
    db.commit()
    db.refresh(device)
    return _enrich_device(device, db)


@router.get("/{device_id}", response_model=DeviceResponse)
def get_device(
    device_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> DeviceResponse:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")
    return _enrich_device(device, db)


@router.put("/{device_id}", response_model=DeviceResponse)
def update_device(
    device_id: str,
    payload: DeviceUpdate,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> DeviceResponse:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")
    updates = payload.model_dump(exclude_unset=True)
    if "name" in updates and updates["name"] != device.name:
        dup = db.query(Device).filter(Device.name == updates["name"]).first()
        if dup:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Another device already uses that name.")
    for field, value in updates.items():
        setattr(device, field, value)
    db.commit()
    db.refresh(device)
    return _enrich_device(device, db)


@router.delete("/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_device(
    device_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> None:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")
    db.delete(device)
    db.commit()
