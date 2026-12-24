"""Deterministic compliance rule evaluation engine."""

from dataclasses import dataclass

from app.compliance.rules.catalog import RULE_CATALOG, RuleDefinition
from app.schemas.normalized_config import NormalizedConfig


@dataclass
class EvaluatedFinding:
    rule_id: str
    title: str
    description: str
    severity: str
    status: str  # PASS | FAIL | WARNING | NOT_APPLICABLE | UNKNOWN
    compliance_reference: str
    evidence: str
    source_line: int | None
    recommended_remediation: str


def evaluate_compliance(normalized: NormalizedConfig, rules: list[RuleDefinition] | None = None) -> list[EvaluatedFinding]:
    """Run all implemented deterministic compliance rules against a normalized configuration.

    AI is intentionally excluded from this engine: results are 100% reproducible and deterministic.
    """
    active_rules = rules if rules is not None else [r for r in RULE_CATALOG if r.implementation_status == "implemented"]
    findings: list[EvaluatedFinding] = []

    for rule in active_rules:
        if rule.implementation_status != "implemented" or rule.evaluator is None:
            continue
        result = rule.evaluator(normalized)
        findings.append(
            EvaluatedFinding(
                rule_id=rule.id,
                title=rule.name,
                description=rule.description,
                severity=rule.severity,
                status=result.status,
                compliance_reference=rule.compliance_reference,
                evidence=result.evidence,
                source_line=result.source_line,
                recommended_remediation=rule.remediation_guidance,
            )
        )
    return findings
