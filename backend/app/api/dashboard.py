"""Aggregated real-time dashboard analytics endpoint backed strictly by SQLite data."""

from collections import defaultdict
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.models.audit import AuditSession
from app.models.device import Device
from app.models.finding import SecurityFinding
from app.models.user import User

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("")
def get_dashboard_metrics(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(get_current_user)],
) -> dict:
    devices = db.query(Device).all()
    audits = db.query(AuditSession).order_by(AuditSession.created_at.desc()).all()

    total_devices = len(devices)
    audited_device_ids = {a.device_id for a in audits if a.device_id}
    audited_devices = len(audited_device_ids)

    # Latest audit per device (or configuration if unlinked) for accurate current posture
    latest_by_target: dict[str, AuditSession] = {}
    for a in audits:
        key = a.device_id or a.configuration_id
        if key not in latest_by_target:
            latest_by_target[key] = a
    latest_audits = list(latest_by_target.values())

    overall_compliance = (
        round(sum(a.compliance_percentage for a in latest_audits) / len(latest_audits), 1)
        if latest_audits
        else 0.0
    )
    avg_risk_score = (
        round(sum(a.risk_score for a in latest_audits) / len(latest_audits), 1)
        if latest_audits
        else 0.0
    )
    critical_findings = sum(a.critical_findings for a in latest_audits)
    high_findings = sum(a.high_findings for a in latest_audits)

    # Compliance by vendor chart data
    vendor_buckets: dict[str, list[float]] = defaultdict(list)
    for a in latest_audits:
        vendor_buckets[a.vendor].append(a.compliance_percentage)

    compliance_by_vendor = [
        {
            "vendor": "Cisco IOS" if v == "cisco_ios" else "Fortinet FortiGate",
            "compliance": round(sum(vals) / len(vals), 1),
            "devices": len(vals),
        }
        for v, vals in sorted(vendor_buckets.items())
    ]

    # Security findings by severity (across latest audits, active FAIL/WARNING issues)
    latest_ids = [a.id for a in latest_audits]
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    pass_count = fail_count = warning_count = unknown_count = 0
    if latest_ids:
        findings = db.query(SecurityFinding).filter(SecurityFinding.audit_id.in_(latest_ids)).all()
        for f in findings:
            if f.status == "PASS":
                pass_count += 1
            elif f.status == "FAIL":
                fail_count += 1
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            elif f.status == "WARNING":
                warning_count += 1
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            elif f.status == "UNKNOWN":
                unknown_count += 1

    findings_by_severity = [
        {"severity": sev, "count": severity_counts[sev]}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ]

    pass_vs_fail = [
        {"name": "PASS", "value": pass_count},
        {"name": "FAIL", "value": fail_count},
        {"name": "WARNING", "value": warning_count},
        {"name": "UNKNOWN", "value": unknown_count},
    ]

    # Chronological audit history trend (up to 12 most recent)
    chronological = list(reversed(audits[:12]))
    audit_history = [
        {
            "id": a.id,
            "label": (a.hostname or "Device")[:14],
            "date": a.created_at.strftime("%b %d %H:%M"),
            "compliance": a.compliance_percentage,
            "risk_score": a.risk_score,
            "vendor": "Cisco" if a.vendor == "cisco_ios" else "Fortinet",
        }
        for a in chronological
    ]

    recent_activities = [
        {
            "id": a.id,
            "hostname": a.hostname or "Unknown Host",
            "vendor": a.vendor,
            "compliance_percentage": a.compliance_percentage,
            "risk_score": a.risk_score,
            "risk_rating": a.risk_rating,
            "critical_findings": a.critical_findings,
            "high_findings": a.high_findings,
            "failed_count": a.failed_count,
            "created_at": a.created_at.isoformat(),
        }
        for a in audits[:6]
    ]

    return {
        "cards": {
            "total_devices": total_devices,
            "audited_devices": audited_devices,
            "overall_compliance": overall_compliance,
            "average_risk_score": avg_risk_score,
            "critical_findings": critical_findings,
            "high_findings": high_findings,
            "total_audits": len(audits),
        },
        "charts": {
            "compliance_by_vendor": compliance_by_vendor,
            "findings_by_severity": findings_by_severity,
            "pass_vs_fail": pass_vs_fail,
            "audit_history": audit_history,
        },
        "recent_activities": recent_activities,
    }
