"""Auditing API endpoints: run audit, list history, view audit details and findings."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.models.audit import AuditSession
from app.models.configuration import UploadedConfiguration
from app.models.device import Device
from app.models.finding import SecurityFinding
from app.models.user import User
from app.schemas.domain import AuditDetailResponse, AuditSummaryResponse, FindingResponse
from app.services.audit_service import run_security_audit

router = APIRouter(prefix="/api/audits", tags=["Audits"])


def _to_summary(audit: AuditSession, db: Session) -> AuditSummaryResponse:
    device_name = None
    if audit.device_id:
        row = db.query(Device.name).filter(Device.id == audit.device_id).first()
        device_name = row[0] if row else None
    cfg_row = db.query(UploadedConfiguration.original_filename).filter(UploadedConfiguration.id == audit.configuration_id).first()
    return AuditSummaryResponse(
        id=audit.id,
        device_id=audit.device_id,
        device_name=device_name,
        configuration_id=audit.configuration_id,
        configuration_filename=cfg_row[0] if cfg_row else None,
        vendor=audit.vendor,
        hostname=audit.hostname,
        status=audit.status,
        compliance_percentage=audit.compliance_percentage,
        risk_score=audit.risk_score,
        risk_rating=audit.risk_rating,
        total_rules=audit.total_rules,
        passed_count=audit.passed_count,
        failed_count=audit.failed_count,
        warning_count=audit.warning_count,
        unknown_count=audit.unknown_count,
        na_count=audit.na_count,
        critical_findings=audit.critical_findings,
        high_findings=audit.high_findings,
        medium_findings=audit.medium_findings,
        low_findings=audit.low_findings,
        ai_summary=audit.ai_summary,
        ai_summary_source=audit.ai_summary_source,
        created_at=audit.created_at,
    )


@router.post("/run/{configuration_id}", response_model=AuditDetailResponse, status_code=status.HTTP_201_CREATED)
def trigger_audit(
    configuration_id: str,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> AuditDetailResponse:
    cfg = db.query(UploadedConfiguration).filter(UploadedConfiguration.id == configuration_id).first()
    if not cfg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Configuration not found.")
    audit = run_security_audit(db, cfg, triggered_by_user_id=current_user.id)
    findings = db.query(SecurityFinding).filter(SecurityFinding.audit_id == audit.id).all()
    summary = _to_summary(audit, db)
    return AuditDetailResponse(
        **summary.model_dump(),
        risk_breakdown=audit.risk_breakdown,
        findings=[FindingResponse.model_validate(f) for f in findings],
    )


@router.get("", response_model=list[AuditSummaryResponse])
def list_audits(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
    vendor: str | None = Query(default=None),
    device_id: str | None = Query(default=None),
) -> list[AuditSummaryResponse]:
    q = db.query(AuditSession)
    if vendor:
        q = q.filter(AuditSession.vendor == vendor)
    if device_id:
        q = q.filter(AuditSession.device_id == device_id)
    rows = q.order_by(AuditSession.created_at.desc()).all()
    return [_to_summary(a, db) for a in rows]


@router.get("/{audit_id}", response_model=AuditDetailResponse)
def get_audit(
    audit_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> AuditDetailResponse:
    audit = db.query(AuditSession).filter(AuditSession.id == audit_id).first()
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit session not found.")
    findings = db.query(SecurityFinding).filter(SecurityFinding.audit_id == audit.id).order_by(SecurityFinding.rule_id).all()
    summary = _to_summary(audit, db)
    return AuditDetailResponse(
        **summary.model_dump(),
        risk_breakdown=audit.risk_breakdown,
        findings=[FindingResponse.model_validate(f) for f in findings],
    )


@router.get("/{audit_id}/findings", response_model=list[FindingResponse])
def get_audit_findings(
    audit_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
) -> list[FindingResponse]:
    exists = db.query(AuditSession.id).filter(AuditSession.id == audit_id).first()
    if not exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit session not found.")
    q = db.query(SecurityFinding).filter(SecurityFinding.audit_id == audit_id)
    if status_filter:
        q = q.filter(SecurityFinding.status == status_filter.upper())
    if severity:
        q = q.filter(SecurityFinding.severity == severity.upper())
    rows = q.order_by(SecurityFinding.rule_id).all()
    return [FindingResponse.model_validate(f) for f in rows]
