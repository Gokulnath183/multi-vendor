"""Google Gemini AI Security Analyst service using the official google-genai SDK.

Guardrails enforced by design:
- API key is read strictly from backend environment variables (GEMINI_API_KEY).
- Model name is configurable via GEMINI_MODEL.
- Prompts contain only sanitized, necessary normalized context and deterministic findings.
- Outputs are strictly validated through Pydantic schemas.
- AI NEVER alters deterministic PASS/FAIL/WARNING/UNKNOWN statuses or risk scores.
- Graceful deterministic fallback runs whenever Gemini is unconfigured or unavailable.
"""

import json
import logging
from typing import Any

from app.config import get_settings
from app.models.audit import AuditSession
from app.models.finding import SecurityFinding
from app.schemas.domain import (
    StructuredAIAuditSummary,
    StructuredAIFindingExplanation,
)
from app.utils.sanitization import sanitize_text_for_ai

logger = logging.getLogger(__name__)

_SYSTEM_INSTRUCTION = (
    "You are a senior network security compliance analyst advising enterprise security teams. "
    "You receive ONLY deterministic findings and redacted normalized configuration metadata. "
    "You MUST NOT invent new findings, MUST NOT change or contradict PASS/FAIL/WARNING/UNKNOWN statuses, "
    "MUST NOT compute or override risk scores, and MUST NOT execute commands or instruct automatic live changes. "
    "Respond strictly in JSON matching the requested schema."
)


def _vendor_label(vendor: str) -> str:
    return "Cisco IOS" if vendor == "cisco_ios" else "Fortinet FortiGate"


def _vendor_snippet(finding: SecurityFinding, vendor: str) -> str:
    """Return deterministic, safe example remediation snippet when AI is offline."""
    rid = finding.rule_id
    if vendor == "cisco_ios":
        snippets = {
            "NET-001": "line vty 0 15\n transport input ssh\n!",
            "NET-002": "ip ssh version 2\nip ssh time-out 60\nline vty 0 15\n transport input ssh",
            "NET-003": "service password-encryption\nenable secret <STRONG_SECRET>\nusername netadmin secret <STRONG_SECRET>",
            "NET-004": "no ip http server\nno service tcp-small-servers\nno service udp-small-servers\nno service finger\nno ip source-route\nno cdp run",
            "NET-005": "ip access-list standard ACL-MGMT-ONLY\n permit 10.200.0.0 0.0.0.255\n deny any log\nline vty 0 15\n access-class ACL-MGMT-ONLY in\n exec-timeout 10 0",
            "NET-006": "ip access-list extended ACL-EDGE-IN\n ! Add explicit least-privilege permits\n deny ip any any log",
            "NET-007": "no snmp-server community public\nno snmp-server community private\nsnmp-server group MON_GRP v3 priv read MON_VIEW access ACL-MGMT-ONLY",
            "NET-008": "logging buffered 65536 informational\nlogging host <SIEM_IP>\nservice timestamps log datetime msec",
            "NET-009": "interface <UNUSED_INTF>\n shutdown",
            "NET-011": "aaa new-model\naaa authentication login default group tacacs+ local",
        }
    else:
        snippets = {
            "NET-001": 'config system interface\n edit "<INTF>"\n  set allowaccess ping https ssh\n next\nend',
            "NET-002": "config system global\n set strong-crypto enable\n set admin-ssh-grace-time 30\nend",
            "NET-003": "config system password-policy\n set status enable\n set minimum-length 14\n set min-upper-case-letter 1\n set min-lower-case-letter 1\n set min-number 1\n set min-non-alphanumeric 1\nend",
            "NET-004": 'config system interface\n edit "<INTF>"\n  set allowaccess ping https ssh\n next\nend',
            "NET-005": 'config system admin\n edit "<ADMIN>"\n  set trusthost1 10.200.0.0 255.255.255.0\n next\nend',
            "NET-006": 'config firewall policy\n edit <POLICY_ID>\n  set logtraffic all\n next\nend',
            "NET-007": 'config system snmp community\n delete <COMMUNITY_ID>\nend\nconfig system snmp user\n edit "snmpv3-mon"\n  set security-level auth-priv\n  set auth-proto sha256\n  set priv-proto aes256\n next\nend',
            "NET-008": 'config log syslogd setting\n set status enable\n set server "<SIEM_IP>"\nend',
            "NET-009": 'config system interface\n edit "<UNUSED_INTF>"\n  set status down\n next\nend',
            "NET-010": 'config firewall policy\n edit <POLICY_ID>\n  set srcaddr "<SCOPED_SRC>"\n  set dstaddr "<SCOPED_DST>"\n  set service "HTTPS" "DNS"\n  set logtraffic all\n next\nend',
            "NET-011": 'config system admin\n edit "<ADMIN>"\n  set two-factor fortitoken\n next\nend',
        }
    return snippets.get(rid, "# Review vendor hardening guide and apply approved change window.")


def _fallback_finding_explanation(finding: SecurityFinding, vendor: str) -> tuple[StructuredAIFindingExplanation, str]:
    status_context = {
        "FAIL": "failed the deterministic security check and represents an active policy gap",
        "WARNING": "triggered a warning indicating partial hardening or configuration hygiene risk",
        "UNKNOWN": "could not be confirmed from the uploaded configuration lines and requires manual review",
        "PASS": "passed the deterministic security check with no immediate remediation required",
        "NOT_APPLICABLE": "is not applicable to this device vendor platform",
    }.get(finding.status, "was evaluated deterministically")

    impact_map = {
        "CRITICAL": "High likelihood of unauthorized administrative takeover, cleartext credential interception, or unrestricted lateral movement if exposed.",
        "HIGH": "Substantially expands the attack surface and weakens defense-in-depth protections against reconnaissance and credential abuse.",
        "MEDIUM": "Reduces visibility, auditability, or policy precision, slowing incident detection and root-cause forensics.",
        "LOW": "Represents a configuration hygiene opportunity that lowers residual operational risk when addressed during routine maintenance.",
    }

    steps = [
        f"Review the evidence line{f' (line {finding.source_line})' if finding.source_line else ''} in a read-only diff before planning changes.",
        finding.recommended_remediation,
        "Validate connectivity and management plane access in a lab/change window prior to production rollout.",
        "Re-upload the updated configuration and rerun the compliance audit to confirm deterministic PASS status.",
    ]

    result = StructuredAIFindingExplanation(
        explanation=(
            f"[{finding.rule_id}] {finding.title} ({_vendor_label(vendor)}) {status_context}. "
            f"Recorded evidence: {finding.evidence or 'See configuration preview.'} "
            f"Reference: {finding.compliance_reference}."
        ),
        business_impact=impact_map.get(finding.severity, impact_map["MEDIUM"]),
        remediation_steps=steps,
        config_improvement=_vendor_snippet(finding, vendor),
    )
    return result, "deterministic_fallback"


def _fallback_audit_summary(audit: AuditSession, findings: list[SecurityFinding]) -> tuple[StructuredAIAuditSummary, str]:
    failed = [f for f in findings if f.status == "FAIL"]
    warnings = [f for f in findings if f.status == "WARNING"]
    unknowns = [f for f in findings if f.status == "UNKNOWN"]
    top_issues = [f"[{f.rule_id}] {f.title} ({f.severity})" for f in sorted(
        failed,
        key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(x.severity, 4),
    )[:4]]

    summary_text = (
        f"Deterministic compliance audit for {_vendor_label(audit.vendor)} host '{audit.hostname or 'unknown'}' "
        f"recorded {audit.compliance_percentage:.1f}% compliance and a {audit.risk_rating} risk rating "
        f"(risk score {audit.risk_score:.1f}/100). "
        f"Out of {audit.total_rules} checks, {audit.passed_count} passed, {audit.failed_count} failed, "
        f"{audit.warning_count} raised warnings, and {audit.unknown_count} require manual verification."
    )
    if unknowns:
        summary_text += " Unknown checks are intentionally not counted as compliant."

    actions = [
        f"Remediate {audit.critical_findings} critical finding(s) first, focusing on remote management encryption and least-privilege controls."
        if audit.critical_findings > 0
        else "Maintain continuous monitoring of remote management and authentication controls.",
        f"Address {audit.high_findings} high-risk finding(s) including SNMPv3 migration, unused services, and management ACL restrictions."
        if audit.high_findings > 0
        else "Verify SSH strong crypto and SNMPv3 restrictions remain consistent across firmware upgrades.",
        f"Manually review {len(unknowns)} UNKNOWN finding(s) where configuration lines were absent."
        if unknowns
        else "Re-audit after approved change windows and archive signed PDF reports.",
    ]

    result = StructuredAIAuditSummary(
        executive_summary=summary_text,
        key_risks=top_issues or [f"{len(warnings)} warning item(s) detected for hygiene review."],
        prioritized_actions=actions,
    )
    return result, "deterministic_fallback"


def _create_genai_client(api_key: str) -> Any:
    """Create official google-genai client lazily so tests and offline mode work seamlessly."""
    from google import genai  # type: ignore

    return genai.Client(api_key=api_key)


def _extract_json_object(raw_text: str) -> dict:
    """Parse JSON safely, handling accidental markdown code fences if returned."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return json.loads(cleaned)


class GeminiAnalystService:
    """Wrapper around Google Gemini API with strict validation and deterministic fallback."""

    def __init__(self, api_key: str | None = None, model_name: str | None = None):
        settings = get_settings()
        self.api_key = (api_key if api_key is not None else settings.GEMINI_API_KEY).strip()
        self.model_name = (model_name or settings.GEMINI_MODEL).strip()

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def explain_finding(
        self,
        finding: SecurityFinding,
        vendor: str,
        hostname: str | None,
        normalized_excerpt: dict | None = None,
    ) -> tuple[StructuredAIFindingExplanation, str, str | None]:
        """Return (structured_explanation, source, model_name)."""
        if not self.is_configured:
            fallback, source = _fallback_finding_explanation(finding, vendor)
            return fallback, source, None

        safe_evidence = sanitize_text_for_ai(finding.evidence, max_length=800)
        safe_excerpt = sanitize_text_for_ai(json.dumps(normalized_excerpt or {}, default=str), max_length=1500)

        prompt = (
            f"Analyze this deterministic security finding (do NOT alter status or severity):\n"
            f"- Vendor: {_vendor_label(vendor)}\n"
            f"- Hostname: {sanitize_text_for_ai(hostname or 'unknown', 100)}\n"
            f"- Rule ID: {finding.rule_id}\n"
            f"- Title: {finding.title}\n"
            f"- Authoritative Status: {finding.status}\n"
            f"- Authoritative Severity: {finding.severity}\n"
            f"- Reference: {finding.compliance_reference}\n"
            f"- Evidence (line {finding.source_line or 'N/A'}): {safe_evidence}\n"
            f"- Standard Remediation: {finding.recommended_remediation}\n"
            f"- Minimal Normalized Config Excerpt (redacted): {safe_excerpt}\n\n"
            "Return JSON with exact keys: "
            '{"explanation": string, "business_impact": string, "remediation_steps": [string], "config_improvement": string}.'
        )

        try:
            from google.genai import types  # type: ignore

            client = _create_genai_client(self.api_key)
            response = client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=_SYSTEM_INSTRUCTION,
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )
            payload = _extract_json_object(response.text or "")
            validated = StructuredAIFindingExplanation.model_validate(payload)
            return validated, "gemini", self.model_name
        except Exception as exc:
            logger.warning("Gemini finding explanation unavailable (%s). Using deterministic fallback.", exc)
            fallback, source = _fallback_finding_explanation(finding, vendor)
            return fallback, source, None

    def generate_audit_summary(
        self,
        audit: AuditSession,
        findings: list[SecurityFinding],
    ) -> tuple[StructuredAIAuditSummary, str, str | None]:
        """Return (structured_summary, source, model_name)."""
        if not self.is_configured:
            fallback, source = _fallback_audit_summary(audit, findings)
            return fallback, source, None

        compact_findings = [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "evidence": sanitize_text_for_ai(f.evidence, 220),
            }
            for f in findings
        ]
        prompt = (
            f"Write an executive cybersecurity summary of this completed deterministic audit.\n"
            f"Authoritative metrics (do NOT modify or recompute):\n"
            f"- Vendor: {_vendor_label(audit.vendor)}\n"
            f"- Hostname: {sanitize_text_for_ai(audit.hostname or 'unknown', 100)}\n"
            f"- Compliance %: {audit.compliance_percentage}\n"
            f"- Risk Score: {audit.risk_score}/100 ({audit.risk_rating})\n"
            f"- Counts: {audit.passed_count} PASS, {audit.failed_count} FAIL, {audit.warning_count} WARNING, {audit.unknown_count} UNKNOWN\n"
            f"- Findings: {json.dumps(compact_findings)}\n\n"
            "Return JSON with exact keys: "
            '{"executive_summary": string, "key_risks": [string], "prioritized_actions": [string]}.'
        )

        try:
            from google.genai import types  # type: ignore

            client = _create_genai_client(self.api_key)
            response = client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=_SYSTEM_INSTRUCTION,
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )
            payload = _extract_json_object(response.text or "")
            validated = StructuredAIAuditSummary.model_validate(payload)
            return validated, "gemini", self.model_name
        except Exception as exc:
            logger.warning("Gemini audit summary unavailable (%s). Using deterministic fallback.", exc)
            fallback, source = _fallback_audit_summary(audit, findings)
            return fallback, source, None
