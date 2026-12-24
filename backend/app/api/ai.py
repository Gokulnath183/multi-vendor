"""AI Security Analyst endpoints powered by Google Gemini with deterministic fallback."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.ai.gemini_service import GeminiAnalystService
from app.core.security import get_current_user
from app.database import get_db
from app.models.ai_recommendation import AIRecommendation
from app.models.audit import AuditSession
from app.models.configuration import UploadedConfiguration
from app.models.finding import SecurityFinding
from app.models.user import User
from app.schemas.domain import AIRecommendationResponse

router = APIRouter(prefix="/api/ai", tags=["AI Security Analyst"])


def _minimal_excerpt(cfg: UploadedConfiguration | None, rule_id: str) -> dict:
    if not cfg or not cfg.normalized_json:
        return {}
    nj = cfg.normalized_json
    section_map = {
        "NET-001": {"telnet": nj.get("telnet")},
        "NET-002": {"ssh": nj.get("ssh")},
        "NET-003": {"password_controls": nj.get("password_controls")},
        "NET-004": {"unused_services": nj.get("unused_services")},
        "NET-005": {"admin_access": nj.get("admin_access")},
        "NET-006": {"acls": (nj.get("acls") or [])[:5], "firewall_policies": (nj.get("firewall_policies") or [])[:5]},
        "NET-007": {"snmp": nj.get("snmp")},
        "NET-008": {"logging": nj.get("logging")},
        "NET-009": {"interfaces": (nj.get("interfaces") or [])[:8]},
        "NET-010": {"firewall_policies": (nj.get("firewall_policies") or [])[:8]},
        "NET-011": {"aaa": nj.get("aaa")},
    }
    return section_map.get(rule_id, {})


@router.post("/explain/{finding_id}", response_model=AIRecommendationResponse)
def explain_finding(
    finding_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> AIRecommendationResponse:
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security finding not found.")
    audit = db.query(AuditSession).filter(AuditSession.id == finding.audit_id).first()
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent audit session not found.")
    cfg = db.query(UploadedConfiguration).filter(UploadedConfiguration.id == audit.configuration_id).first()

    service = GeminiAnalystService()
    structured, source, model_name = service.explain_finding(
        finding=finding,
        vendor=audit.vendor,
        hostname=audit.hostname,
        normalized_excerpt=_minimal_excerpt(cfg, finding.rule_id),
    )

    rec = AIRecommendation(
        audit_id=audit.id,
        finding_id=finding.id,
        recommendation_type="finding_explanation",
        source=source,
        model_name=model_name,
        explanation=structured.explanation,
        business_impact=structured.business_impact,
        remediation_steps=structured.remediation_steps,
        config_improvement=structured.config_improvement,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return AIRecommendationResponse.model_validate(rec)


@router.post("/audit-summary/{audit_id}", response_model=AIRecommendationResponse)
def generate_audit_summary(
    audit_id: str,
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> AIRecommendationResponse:
    audit = db.query(AuditSession).filter(AuditSession.id == audit_id).first()
    if not audit:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit session not found.")
    findings = db.query(SecurityFinding).filter(SecurityFinding.audit_id == audit.id).all()

    service = GeminiAnalystService()
    structured, source, model_name = service.generate_audit_summary(audit=audit, findings=findings)

    audit.ai_summary = structured.executive_summary
    audit.ai_summary_source = source

    rec = AIRecommendation(
        audit_id=audit.id,
        finding_id=None,
        recommendation_type="audit_summary",
        source=source,
        model_name=model_name,
        explanation=structured.executive_summary,
        business_impact="; ".join(structured.key_risks),
        remediation_steps=structured.prioritized_actions,
        config_improvement="",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return AIRecommendationResponse.model_validate(rec)


@router.get("/recommendations", response_model=list[AIRecommendationResponse])
def list_recommendations(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
    audit_id: str | None = None,
) -> list[AIRecommendationResponse]:
    q = db.query(AIRecommendation)
    if audit_id:
        q = q.filter(AIRecommendation.audit_id == audit_id)
    rows = q.order_by(AIRecommendation.created_at.desc()).limit(50).all()
    return [AIRecommendationResponse.model_validate(r) for r in rows]
