"""Compliance rule catalog and summary endpoints."""

from collections import defaultdict
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.models.audit import AuditSession
from app.models.compliance_rule import ComplianceRule
from app.models.user import User
from app.schemas.domain import ComplianceRuleResponse, ComplianceSummaryResponse

router = APIRouter(prefix="/api/compliance", tags=["Compliance"])

FRAMEWORK_DISCLAIMER = (
    "Rules reference CIS Cisco IOS/FortiGate Benchmarks and NIST SP 800-53 Rev.5 controls as guidance. "
    "Implemented checks represent a focused technical subset and do NOT constitute complete CIS or NIST certification."
)


@router.get("/rules", response_model=list[ComplianceRuleResponse])
def list_compliance_rules(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
    vendor: str | None = Query(default=None),
    implementation_status: str | None = Query(default=None),
) -> list[ComplianceRuleResponse]:
    rows = db.query(ComplianceRule).order_by(ComplianceRule.implementation_status, ComplianceRule.id).all()
    if vendor:
        rows = [r for r in rows if vendor in (r.vendor_applicability or [])]
    if implementation_status:
        rows = [r for r in rows if r.implementation_status == implementation_status]
    return [ComplianceRuleResponse.model_validate(r) for r in rows]


@router.get("/summary", response_model=ComplianceSummaryResponse)
def get_compliance_summary(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> ComplianceSummaryResponse:
    rules = db.query(ComplianceRule).all()
    audits = db.query(AuditSession).all()

    implemented = sum(1 for r in rules if r.implementation_status == "implemented")
    planned = sum(1 for r in rules if r.implementation_status == "planned")
    avg_comp = round(sum(a.compliance_percentage for a in audits) / len(audits), 1) if audits else 0.0

    cat_map: dict[str, int] = defaultdict(int)
    sev_map: dict[str, int] = defaultdict(int)
    for r in rules:
        if r.implementation_status == "implemented":
            cat_map[r.category] += 1
            sev_map[r.severity] += 1

    vendor_scores: dict[str, list[float]] = defaultdict(list)
    for a in audits:
        vendor_scores[a.vendor].append(a.compliance_percentage)

    by_vendor = [
        {
            "vendor": v,
            "label": "Cisco IOS" if v == "cisco_ios" else "Fortinet FortiGate",
            "audit_count": len(scores),
            "avg_compliance": round(sum(scores) / len(scores), 1),
        }
        for v, scores in vendor_scores.items()
    ]

    return ComplianceSummaryResponse(
        total_rules=len(rules),
        implemented_rules=implemented,
        planned_rules=planned,
        total_audits=len(audits),
        average_compliance=avg_comp,
        framework_disclaimer=FRAMEWORK_DISCLAIMER,
        by_category=[{"category": k, "count": v} for k, v in sorted(cat_map.items())],
        by_severity=[{"severity": s, "count": sev_map.get(s, 0)} for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
        by_vendor=by_vendor,
    )
