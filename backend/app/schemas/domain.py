"""Audit session, finding, compliance, AI, report, and settings schemas."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    audit_id: str
    rule_id: str
    title: str
    description: str
    severity: str
    status: str
    compliance_reference: str
    evidence: str
    source_line: int | None
    recommended_remediation: str


class AuditSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_id: str | None
    device_name: str | None = None
    configuration_id: str
    configuration_filename: str | None = None
    vendor: str
    hostname: str | None
    status: str
    compliance_percentage: float
    risk_score: float
    risk_rating: str
    total_rules: int
    passed_count: int
    failed_count: int
    warning_count: int
    unknown_count: int
    na_count: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    ai_summary: str | None
    ai_summary_source: str | None
    created_at: datetime


class AuditDetailResponse(AuditSummaryResponse):
    risk_breakdown: dict | None = None
    findings: list[FindingResponse] = Field(default_factory=list)


class ComplianceRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    category: str
    description: str
    vendor_applicability: list[str]
    severity: str
    compliance_reference: str
    evaluation_logic: str
    remediation_guidance: str
    implementation_status: str
    is_enabled: bool


class ComplianceSummaryResponse(BaseModel):
    total_rules: int
    implemented_rules: int
    planned_rules: int
    total_audits: int
    average_compliance: float
    framework_disclaimer: str
    by_category: list[dict]
    by_severity: list[dict]
    by_vendor: list[dict]


class StructuredAIFindingExplanation(BaseModel):
    """Structured response validated via Pydantic for Gemini output."""

    explanation: str = Field(min_length=10, max_length=2500)
    business_impact: str = Field(min_length=10, max_length=1500)
    remediation_steps: list[str] = Field(min_length=1, max_length=10)
    config_improvement: str = Field(default="", max_length=2500)


class StructuredAIAuditSummary(BaseModel):
    """Structured executive summary validated via Pydantic for Gemini output."""

    executive_summary: str = Field(min_length=20, max_length=3000)
    key_risks: list[str] = Field(default_factory=list, max_length=8)
    prioritized_actions: list[str] = Field(default_factory=list, max_length=8)


class AIRecommendationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    audit_id: str
    finding_id: str | None
    recommendation_type: str
    source: Literal["gemini", "deterministic_fallback"]
    model_name: str | None
    explanation: str
    business_impact: str
    remediation_steps: list[str]
    config_improvement: str
    created_at: datetime


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    audit_id: str
    title: str
    filename: str
    file_size_bytes: int
    generated_at: datetime
    hostname: str | None = None
    vendor: str | None = None
    compliance_percentage: float | None = None
    risk_score: float | None = None


class SettingsResponse(BaseModel):
    app_name: str
    app_version: str
    environment: str
    gemini_configured: bool
    gemini_model: str
    max_upload_size_mb: int
    allowed_extensions: list[str]
    database_backend: str
    read_only_audit_mode: bool = True
    device_auto_connect: bool = False
    ai_guardrails: list[str]
    risk_formula_description: str
    framework_notice: str
