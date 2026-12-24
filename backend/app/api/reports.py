"""PDF report generation, listing, and download endpoints."""

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.security import get_current_user
from app.database import get_db
from app.models.audit import AuditSession
from app.models.report import GeneratedReport
from app.models.user import User
from app.schemas.domain import ReportResponse
from app.services.report_service import generate_pdf_report
from app.utils.sanitization import ensure_safe_path

router = APIRouter(prefix="/api/reports", tags=["Reports"])


def _enrich_report(report: GeneratedReport, db: Session) -> ReportResponse:
    audit = db.query(AuditSession).filter(AuditSession.id == report.audit_id).first()
    return ReportResponse(
        id=report.id,
        audit_id=report.audit_id,
        title=report.title,
        filename=report.filename,
        file_size_bytes=report.file_size_bytes,
        generated_at=report.generated_at,
        hostname=audit.hostname if audit else None,
        vendor=audit.vendor if audit else None,
        compliance_percentage=audit.compliance_percentage if audit else None,
        risk_score=audit.risk_score if audit else None,
    )


@router.post("/generate/{audit_id}", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_report(
    audit_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> ReportResponse:
    audit = db.query(AuditSession).filter(AuditSession.id == audit_id).first()
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit session not found.")
    report = generate_pdf_report(db, audit)
    return _enrich_report(report, db)


@router.get("", response_model=list[ReportResponse])
def list_reports(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> list[ReportResponse]:
    rows = db.query(GeneratedReport).order_by(GeneratedReport.generated_at.desc()).all()
    return [_enrich_report(r, db) for r in rows]


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> FileResponse:
    report = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    settings = get_settings()
    try:
        safe_path = ensure_safe_path(settings.report_path, Path(report.file_path))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid report file path.") from exc
    if not safe_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing from disk.")
    return FileResponse(
        path=str(safe_path),
        media_type="application/pdf",
        filename=report.filename,
    )
