# AI-Driven Multi-Vendor Network Security Compliance Auditor

A production-style, read-only full-stack cybersecurity platform for auditing **Cisco IOS** and **Fortinet FortiGate** network configurations using deterministic CIS/NIST-referenced rules, transparent severity-weighted risk scoring, **Google Gemini AI** explanations (via the official `google-genai` SDK with graceful deterministic fallback), and **ReportLab PDF** report generation.

> **Safety & Compliance Notice:** This tool performs offline, read-only analysis of uploaded configuration files (`.txt`, `.cfg`). It never executes configuration commands, never auto-connects to live network devices, and never allows AI to override deterministic `PASS`/`FAIL`/`WARNING`/`UNKNOWN` findings or risk scores. Implemented checks cover a focused subset of CIS Benchmarks and NIST SP 800-53 Rev.5 guidance—not formal certification.

## Features

- **Dark Cybersecurity Dashboard:** Real-time KPI cards and Recharts visualizations (Compliance by Vendor, Findings by Severity, Audit History Trend, Pass/Fail/Warning/Unknown Breakdown) backed strictly by SQLite.
- **Device Inventory (CRUD):** Simulated Cisco IOS & Fortinet FortiGate device records with IP validation, search, filtering, and quick audit launching.
- **Secure Configuration Upload:** `.txt`/`.cfg` validation, 5 MB limit, null-byte binary rejection, SHA-256 hashing, path-traversal protection, upload progress bar, vendor auto-detection with manual override, and raw + Normalized JSON preview.
- **Multi-Vendor Parser Engine:**
  - `cisco_ios`: TextFSM interface template + line-indexed section parser (hostname, interfaces, SSH/Telnet, AAA, password controls, ACLs, SNMP, logging, unused services).
  - `fortinet_fortigate`: Line-indexed FortiOS `config`/`edit`/`set` block parser (hostname, admin accounts & trusted hosts, interfaces, allowaccess, password policy, firewall policies, security profiles, SNMP, logging).
- **Deterministic Compliance Rule Engine:** 11 implemented technical checks (`NET-001`–`NET-011`) plus 3 transparently labeled planned framework items (`PLAN-001`–`PLAN-003`). `UNKNOWN` configuration values never silently pass.
- **Transparent Risk Scoring:** Documented severity-weighted formula (`CRITICAL=25`, `HIGH=15`, `MEDIUM=8`, `LOW=3`; `FAIL=1.0`, `WARNING=0.5`, `UNKNOWN=0.35`, `PASS=0.0`).
- **Gemini AI Security Analyst:** Uses `google-genai` with Pydantic-validated structured outputs, secret redaction before prompting, and automatic deterministic fallback when `GEMINI_API_KEY` is unset or unavailable.
- **PDF Compliance Reports:** ReportLab PDF generation and authenticated download containing device info, scores, evidence, AI recommendations, and remediation steps.

## Quick Start

### 1. Backend Setup

```bash
cd network-compliance-auditor/backend
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env           # Optionally set GEMINI_API_KEY and SECRET_KEY
uvicorn app.main:app --reload --port 8000
```

API docs available at `http://localhost:8000/docs`. On first boot, SQLite initializes automatically and seeds:
- Compliance rule catalog (`NET-001`–`NET-011`, `PLAN-001`–`PLAN-003`)
- Demo analyst account: `analyst@netsec-audit.com` / `AuditSecure!2026`
- 4 simulated devices (`HQ-CORE-SW01`, `HQ-EDGE-RTR02`, `FG-PERIMETER-01`, `FG-BRANCH-02`) with real sample configs, executed deterministic audits, and 1 sample PDF report.

### 2. Frontend Setup

```bash
cd network-compliance-auditor/frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests to `http://127.0.0.1:8000`.

### 3. Running Automated Tests & Build Validation

```bash
# Backend pytest suite (uses isolated temp SQLite DB & mocked Gemini client)
cd network-compliance-auditor/backend
./.venv/bin/pytest -v

# Frontend TypeScript check & production build
cd ../frontend
npm run build
```

## Documentation

- [Architecture Guide](docs/architecture.md)
- [REST API Documentation](docs/api-documentation.md)
