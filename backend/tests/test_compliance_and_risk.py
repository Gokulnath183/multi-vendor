"""Tests for deterministic compliance rule engine and risk scoring."""

from pathlib import Path

from app.compliance.rule_engine import evaluate_compliance
from app.parsers import parse_cisco_ios, parse_fortinet_fortigate
from app.schemas.normalized_config import NormalizedConfig
from app.services.risk_service import calculate_risk_and_compliance

SAMPLES = Path(__file__).resolve().parent.parent.parent / "sample-configs"


def test_cisco_insecure_vs_hardened_scores():
    insecure = parse_cisco_ios((SAMPLES / "cisco" / "core-sw-01-insecure.cfg").read_text(encoding="utf-8"))
    hardened = parse_cisco_ios((SAMPLES / "cisco" / "edge-rtr-02-hardened.cfg").read_text(encoding="utf-8"))

    inc_findings = evaluate_compliance(insecure)
    har_findings = evaluate_compliance(hardened)

    inc_metrics = calculate_risk_and_compliance(inc_findings)
    har_metrics = calculate_risk_and_compliance(har_findings)

    assert inc_metrics["critical_findings"] >= 2
    assert inc_metrics["risk_rating"] == "CRITICAL"
    assert har_metrics["compliance_percentage"] > inc_metrics["compliance_percentage"]
    assert har_metrics["risk_score"] < inc_metrics["risk_score"]

    # NET-010 firewall rule is NOT_APPLICABLE on Cisco IOS
    by_id = {f.rule_id: f for f in inc_findings}
    assert by_id["NET-010"].status == "NOT_APPLICABLE"
    assert by_id["NET-001"].status == "FAIL"


def test_fortinet_insecure_vs_hardened_scores():
    insecure = parse_fortinet_fortigate((SAMPLES / "fortinet" / "fg-perimeter-01-insecure.conf.txt").read_text(encoding="utf-8"))
    hardened = parse_fortinet_fortigate((SAMPLES / "fortinet" / "fg-branch-02-hardened.cfg").read_text(encoding="utf-8"))

    inc_metrics = calculate_risk_and_compliance(evaluate_compliance(insecure))
    har_metrics = calculate_risk_and_compliance(evaluate_compliance(hardened))

    assert inc_metrics["risk_score"] > 60
    assert har_metrics["compliance_percentage"] >= 85.0
    assert har_metrics["risk_rating"] == "LOW"


def test_unknown_values_never_auto_pass():
    # Minimal empty config should yield UNKNOWN (not PASS) for missing settings
    empty_norm = NormalizedConfig(vendor="cisco_ios", hostname="MINIMAL")
    findings = evaluate_compliance(empty_norm)
    metrics = calculate_risk_and_compliance(findings)

    by_id = {f.rule_id: f for f in findings}
    assert by_id["NET-001"].status == "UNKNOWN"
    assert by_id["NET-002"].status == "UNKNOWN"
    assert by_id["NET-003"].status == "UNKNOWN"
    assert by_id["NET-007"].status == "UNKNOWN"
    assert metrics["unknown_count"] >= 5
    assert metrics["compliance_percentage"] == 0.0
    assert metrics["risk_score"] > 0.0
