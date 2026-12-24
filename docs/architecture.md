# System Architecture

## High-Level Data Flow

```text
React + TypeScript + Vite (Tailwind v4, Recharts)
        │  JWT Bearer Auth + Axios (/api/*)
        ▼
FastAPI Backend (SQLAlchemy 2.0 + SQLite)
  ├── Secure File Service (.txt/.cfg, <=5MB, UTF-8/no NUL, SHA-256, safe path)
  ├── Multi-Vendor Detector & Parsers
  │     ├── cisco_parser.py (TextFSM interface template + line-indexed parser)
  │     └── fortinet_parser.py (FortiOS config/edit/set block parser)
  │             └── Common Schema: NormalizedConfig (JSON + source line refs)
  ├── Deterministic Compliance Engine (NET-001..NET-011; CIS/NIST guidance)
  │     └── Produces PASS / FAIL / WARNING / NOT_APPLICABLE / UNKNOWN
  ├── Transparent Risk Scoring Engine
  │     └── Authoritative risk_score (0–100), risk_rating, compliance_percentage
  ├── Gemini AI Security Analyst (official google-genai SDK)
  │     ├── Secret/control-char redaction before prompt creation
  │     ├── Pydantic-validated structured JSON output
  │     └── Deterministic fallback when API key missing or call fails
  └── ReportLab PDF Generator
        └── Persisted PDF files served via authenticated FileResponse
```

## Security Design

1. **Authentication:** Passwords hashed with `bcrypt` (12 rounds). Stateless HS256 JWT tokens validated on all protected endpoints.
2. **Untrusted Configuration Handling:** Uploaded files are renamed with random UUIDs, validated for extension (`.txt`, `.cfg`), size (`MAX_UPLOAD_SIZE_MB`), and absence of binary null bytes. `ensure_safe_path()` prevents path traversal. Uploaded commands are never executed.
3. **AI Isolation:** Gemini never sees raw secrets (redacted via `sanitize_text_for_ai`) and receives no authority to alter database findings, `PASS`/`FAIL` verdicts, or risk scores.
4. **No Live Device Connections:** Inventory records are simulated metadata only. All auditing is offline and read-only.

## Database Schema (SQLite / SQLAlchemy 2.0)

| Table | Purpose |
| --- | --- |
| `users` | Authenticated analysts and roles (`bcrypt` password hash) |
| `devices` | Network device inventory metadata & latest audit timestamp |
| `uploaded_configurations` | File metadata, SHA-256 hash, vendor detection, preview, and `normalized_json` |
| `audit_sessions` | Compliance %, risk score/rating, risk breakdown JSON, summary counts |
| `compliance_rules` | Rule metadata, vendor applicability, framework references, implementation status |
| `security_findings` | Individual rule verdicts (`PASS`/`FAIL`/`WARNING`/`UNKNOWN`/`NOT_APPLICABLE`), evidence, line number |
| `ai_recommendations` | Stored Gemini / deterministic fallback explanations and executive summaries |
| `generated_reports` | Metadata and safe disk path for generated ReportLab PDFs |
