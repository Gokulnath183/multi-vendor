export type VendorType = 'cisco_ios' | 'fortinet_fortigate';
export type FindingStatus = 'PASS' | 'FAIL' | 'WARNING' | 'NOT_APPLICABLE' | 'UNKNOWN';
export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Device {
  id: string;
  name: string;
  vendor: VendorType;
  device_type: string;
  management_ip: string;
  location: string;
  status: 'active' | 'pending_audit' | 'inactive';
  description?: string | null;
  last_audit_date?: string | null;
  created_at: string;
  updated_at: string;
  configuration_count: number;
  latest_config_id?: string | null;
  latest_config_filename?: string | null;
  latest_compliance?: number | null;
  latest_risk_score?: number | null;
}

export interface ConfigurationSummary {
  id: string;
  device_id?: string | null;
  device_name?: string | null;
  original_filename: string;
  file_size_bytes: number;
  sha256_hash: string;
  detected_vendor: string;
  vendor: VendorType;
  detection_confidence: string;
  hostname_detected?: string | null;
  line_count: number;
  uploaded_at: string;
}

export interface ConfigurationDetail extends ConfigurationSummary {
  preview_text: string;
  normalized_json?: Record<string, unknown> | null;
}

export interface SecurityFinding {
  id: string;
  audit_id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: FindingStatus;
  compliance_reference: string;
  evidence: string;
  source_line?: number | null;
  recommended_remediation: string;
}

export interface AuditSummary {
  id: string;
  device_id?: string | null;
  device_name?: string | null;
  configuration_id: string;
  configuration_filename?: string | null;
  vendor: VendorType;
  hostname?: string | null;
  status: string;
  compliance_percentage: number;
  risk_score: number;
  risk_rating: SeverityLevel;
  total_rules: number;
  passed_count: number;
  failed_count: number;
  warning_count: number;
  unknown_count: number;
  na_count: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  ai_summary?: string | null;
  ai_summary_source?: string | null;
  created_at: string;
}

export interface AuditDetail extends AuditSummary {
  risk_breakdown?: {
    formula: string;
    severity_weights: Record<string, number>;
    status_multipliers: Record<string, number>;
    weighted_penalty: number;
    max_applicable_weight: number;
    top_penalties: Array<{
      rule_id: string;
      title: string;
      severity: SeverityLevel;
      status: FindingStatus;
      penalty: number;
    }>;
  } | null;
  findings: SecurityFinding[];
}

export interface ComplianceRule {
  id: string;
  name: string;
  category: string;
  description: string;
  vendor_applicability: string[];
  severity: SeverityLevel;
  compliance_reference: string;
  evaluation_logic: string;
  remediation_guidance: string;
  implementation_status: 'implemented' | 'planned';
  is_enabled: boolean;
}

export interface ComplianceSummary {
  total_rules: number;
  implemented_rules: number;
  planned_rules: number;
  total_audits: number;
  average_compliance: number;
  framework_disclaimer: string;
  by_category: Array<{ category: string; count: number }>;
  by_severity: Array<{ severity: string; count: number }>;
  by_vendor: Array<{ vendor: string; label: string; audit_count: number; avg_compliance: number }>;
}

export interface AIRecommendation {
  id: string;
  audit_id: string;
  finding_id?: string | null;
  recommendation_type: 'finding_explanation' | 'audit_summary';
  source: 'gemini' | 'deterministic_fallback';
  model_name?: string | null;
  explanation: string;
  business_impact: string;
  remediation_steps: string[];
  config_improvement: string;
  created_at: string;
}

export interface ReportRecord {
  id: string;
  audit_id: string;
  title: string;
  filename: string;
  file_size_bytes: number;
  generated_at: string;
  hostname?: string | null;
  vendor?: string | null;
  compliance_percentage?: number | null;
  risk_score?: number | null;
}

export interface DashboardData {
  cards: {
    total_devices: number;
    audited_devices: number;
    overall_compliance: number;
    average_risk_score: number;
    critical_findings: number;
    high_findings: number;
    total_audits: number;
  };
  charts: {
    compliance_by_vendor: Array<{ vendor: string; compliance: number; devices: number }>;
    findings_by_severity: Array<{ severity: string; count: number }>;
    pass_vs_fail: Array<{ name: string; value: number }>;
    audit_history: Array<{ id: string; label: string; date: string; compliance: number; risk_score: number; vendor: string }>;
  };
  recent_activities: Array<{
    id: string;
    hostname: string;
    vendor: VendorType;
    compliance_percentage: number;
    risk_score: number;
    risk_rating: SeverityLevel;
    critical_findings: number;
    high_findings: number;
    failed_count: number;
    created_at: string;
  }>;
}

export interface SettingsInfo {
  app_name: string;
  app_version: string;
  environment: string;
  gemini_configured: boolean;
  gemini_model: string;
  max_upload_size_mb: number;
  allowed_extensions: string[];
  database_backend: string;
  read_only_audit_mode: boolean;
  device_auto_connect: boolean;
  ai_guardrails: string[];
  risk_formula_description: string;
  framework_notice: string;
}
