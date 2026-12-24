"""Audit orchestration service connecting parsers, rule engine, risk scoring, and persistence."""

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.compliance.rule_engine import evaluate_compliance
from app.models.audit import AuditSession
from app.models.configuration import UploadedConfiguration
from app.models.device import Device
from app.models.finding import SecurityFinding
from app.parsers import parse_configuration
from app.schemas.normalized_config import NormalizedConfig
from app.services.risk_service import calculate_risk_and_compliance


def run_security_audit(
    db: Session,
    configuration: UploadedConfiguration,
    triggered_by_user_id: str | None = None,
) -> AuditSession:
    """Execute deterministic multi-vendor compliance audit for a stored configuration."""
    # Re-parse if normalized JSON is absent; otherwise reuse validated normalized structure
    if configuration.normalized_json:
        normalized = NormalizedConfig.model_validate(configuration.normalized_json)
    else:
        raw_text = Path(configuration.storage_path).read_text(encoding="utf-8", errors="replace")
        normalized = parse_configuration(raw_text, configuration.vendor)
        configuration.normalized_json = normalized.model_dump()
        configuration.hostname_detected = normalized.hostname

    evaluated_findings = evaluate_compliance(normalized)
    metrics = calculate_risk_and_compliance(evaluated_findings)

    audit = AuditSession(
        device_id=configuration.device_id,
        configuration_id=configuration.id,
        triggered_by=triggered_by_user_id,
        vendor=configuration.vendor,
        hostname=normalized.hostname or configuration.hostname_detected,
        status="completed",
        compliance_percentage=metrics["compliance_percentage"],
        risk_score=metrics["risk_score"],
        risk_rating=metrics["risk_rating"],
        risk_breakdown=metrics["risk_breakdown"],
        total_rules=metrics["total_rules"],
        passed_count=metrics["passed_count"],
        failed_count=metrics["failed_count"],
        warning_count=metrics["warning_count"],
        unknown_count=metrics["unknown_count"],
        na_count=metrics["na_count"],
        critical_findings=metrics["critical_findings"],
        high_findings=metrics["high_findings"],
        medium_findings=metrics["medium_findings"],
        low_findings=metrics["low_findings"],
    )
    db.add(audit)
    db.flush()

    for ef in evaluated_findings:
        db.add(
            SecurityFinding(
                audit_id=audit.id,
                rule_id=ef.rule_id,
                title=ef.title,
                description=ef.description,
                severity=ef.severity,
                status=ef.status,
                compliance_reference=ef.compliance_reference,
                evidence=ef.evidence,
                source_line=ef.source_line,
                recommended_remediation=ef.recommended_remediation,
            )
        )

    if configuration.device_id:
        device = db.query(Device).filter(Device.id == configuration.device_id).first()
        if device:
            device.last_audit_date = datetime.now(timezone.utc)
            device.status = "active"

    db.commit()
    db.refresh(audit)
    return audit
