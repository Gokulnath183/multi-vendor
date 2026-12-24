"""Transparent, deterministic severity-weighted risk scoring engine.

Formula (documented and exposed via UI & API):
- Severity weights: CRITICAL = 25, HIGH = 15, MEDIUM = 8, LOW = 3
- Status multipliers: FAIL = 1.0, WARNING = 0.5, UNKNOWN = 0.35, PASS = 0.0, NOT_APPLICABLE = 0.0
- Risk Score (0-100) = min(100, (sum(weight * multiplier) / max_possible_weight) * 100)
- Compliance Percentage = (PASS count / applicable evaluated rules excluding NOT_APPLICABLE) * 100
  Note: UNKNOWN findings are NOT counted as PASS.
"""

from app.compliance.rule_engine import EvaluatedFinding

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 8.0,
    "LOW": 3.0,
}

STATUS_MULTIPLIERS: dict[str, float] = {
    "FAIL": 1.0,
    "WARNING": 0.5,
    "UNKNOWN": 0.35,
    "PASS": 0.0,
    "NOT_APPLICABLE": 0.0,
}

FORMULA_EXPLANATION = (
    "Severity weights: CRITICAL=25, HIGH=15, MEDIUM=8, LOW=3. "
    "Status multipliers: FAIL=1.0, WARNING=0.5, UNKNOWN=0.35, PASS=0.0, NOT_APPLICABLE=0.0. "
    "Risk Score (0-100) = round(min(100, weighted_penalty / total_applicable_weight * 100), 1). "
    "Compliance % = round(PASS / applicable_rules * 100, 1). UNKNOWN checks never auto-pass."
)


def calculate_risk_and_compliance(findings: list[EvaluatedFinding]) -> dict:
    """Compute authoritative risk score, rating, compliance %, and severity counters."""
    passed = failed = warning = unknown = na = 0
    critical_issues = high_issues = medium_issues = low_issues = 0
    weighted_penalty = 0.0
    max_weight = 0.0
    item_contributions: list[dict] = []

    for f in findings:
        weight = SEVERITY_WEIGHTS.get(f.severity, 3.0)
        mult = STATUS_MULTIPLIERS.get(f.status, 0.35)

        if f.status == "NOT_APPLICABLE":
            na += 1
            continue

        max_weight += weight
        contribution = round(weight * mult, 2)
        weighted_penalty += contribution

        if f.status == "PASS":
            passed += 1
        elif f.status == "FAIL":
            failed += 1
        elif f.status == "WARNING":
            warning += 1
        else:
            unknown += 1

        if f.status in {"FAIL", "WARNING"}:
            if f.severity == "CRITICAL":
                critical_issues += 1
            elif f.severity == "HIGH":
                high_issues += 1
            elif f.severity == "MEDIUM":
                medium_issues += 1
            else:
                low_issues += 1

        if contribution > 0:
            item_contributions.append(
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "status": f.status,
                    "penalty": contribution,
                }
            )

    applicable = passed + failed + warning + unknown
    compliance_percentage = round((passed / applicable) * 100.0, 1) if applicable > 0 else 0.0
    risk_score = round(min(100.0, (weighted_penalty / max_weight) * 100.0), 1) if max_weight > 0 else 0.0

    if risk_score >= 65 or critical_issues >= 2:
        risk_rating = "CRITICAL"
    elif risk_score >= 40 or critical_issues >= 1:
        risk_rating = "HIGH"
    elif risk_score >= 15:
        risk_rating = "MEDIUM"
    else:
        risk_rating = "LOW"

    return {
        "compliance_percentage": compliance_percentage,
        "risk_score": risk_score,
        "risk_rating": risk_rating,
        "total_rules": len(findings),
        "passed_count": passed,
        "failed_count": failed,
        "warning_count": warning,
        "unknown_count": unknown,
        "na_count": na,
        "critical_findings": critical_issues,
        "high_findings": high_issues,
        "medium_findings": medium_issues,
        "low_findings": low_issues,
        "risk_breakdown": {
            "formula": FORMULA_EXPLANATION,
            "severity_weights": SEVERITY_WEIGHTS,
            "status_multipliers": STATUS_MULTIPLIERS,
            "weighted_penalty": round(weighted_penalty, 2),
            "max_applicable_weight": round(max_weight, 2),
            "top_penalties": sorted(item_contributions, key=lambda x: x["penalty"], reverse=True),
        },
    }
