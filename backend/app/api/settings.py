"""Application settings and health check endpoints."""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.security import get_current_user
from app.database import get_db
from app.models.user import User
from app.schemas.domain import SettingsResponse
from app.services.risk_service import FORMULA_EXPLANATION

router = APIRouter(prefix="/api", tags=["System"])


@router.get("/health")
def health_check(db: Annotated[Session, Depends(get_db)]) -> dict:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    settings = get_settings()
    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "error",
        "gemini_configured": settings.gemini_configured,
        "gemini_model": settings.GEMINI_MODEL,
        "version": settings.APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/settings", response_model=SettingsResponse)
def get_app_settings(_user: Annotated[User, Depends(get_current_user)]) -> SettingsResponse:
    settings = get_settings()
    return SettingsResponse(
        app_name=settings.APP_NAME,
        app_version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        gemini_configured=settings.gemini_configured,
        gemini_model=settings.GEMINI_MODEL,
        max_upload_size_mb=settings.MAX_UPLOAD_SIZE_MB,
        allowed_extensions=list(settings.ALLOWED_EXTENSIONS),
        database_backend="SQLite (SQLAlchemy 2.0)",
        read_only_audit_mode=True,
        device_auto_connect=False,
        ai_guardrails=[
            "Gemini API key stored solely in backend environment variables.",
            "AI cannot modify deterministic PASS/FAIL/WARNING/UNKNOWN findings.",
            "AI cannot compute or override authoritative risk scores.",
            "AI cannot execute commands or push changes to network devices.",
            "Secrets and control characters are redacted prior to prompt submission.",
            "All AI responses are validated with Pydantic schemas; deterministic fallback activates on failure.",
        ],
        risk_formula_description=FORMULA_EXPLANATION,
        framework_notice=(
            "Compliance checks reference CIS Benchmarks and NIST SP 800-53 Rev.5 guidance. "
            "Not all framework requirements are implemented; see Compliance Rules for planned items."
        ),
    )
