# REST API Documentation

Base URL: `http://localhost:8000` (interactive OpenAPI docs at `/docs`).

All endpoints except `/api/health`, `/api/auth/register`, and `/api/auth/login` require an `Authorization: Bearer <token>` header.

## Authentication
- `POST /api/auth/register` — Create analyst account and return JWT token (`201`).
- `POST /api/auth/login` — Authenticate with email/password and return JWT token (`200`).
- `GET /api/auth/me` — Return current authenticated user profile.

## Dashboard & System
- `GET /api/health` — Database connectivity, Gemini configuration status, version.
- `GET /api/settings` — Runtime configuration, AI guardrails, risk formula, framework notice.
- `GET /api/dashboard` — Live KPI cards, 4 chart datasets, and recent audit activity.

## Devices
- `GET /api/devices?vendor=&search=` — List devices enriched with latest config & audit metrics.
- `POST /api/devices` — Create device record (`201`). Validates IPv4/IPv6 management IP.
- `GET /api/devices/{id}` — Retrieve single device record.
- `PUT /api/devices/{id}` — Update device fields.
- `DELETE /api/devices/{id}` — Delete device and cascade associated records (`204`).

## Configurations
- `POST /api/configurations/upload` — Multipart upload (`file`, optional `device_id`, optional `vendor_override`). Validates `.txt`/`.cfg`, <=5 MB, plain text, detects vendor, and returns preview + `normalized_json`.
- `GET /api/configurations` — List uploaded configurations.
- `GET /api/configurations/{id}` — Retrieve configuration preview and full normalized JSON.

## Auditing
- `POST /api/audits/run/{configuration_id}` — Run deterministic rule engine and risk scorer (`201`).
- `GET /api/audits?vendor=&device_id=` — List audit sessions (newest first).
- `GET /api/audits/{id}` — Audit detail including `risk_breakdown` and all `findings`.
- `GET /api/audits/{id}/findings?status=&severity=` — Filtered findings for an audit session.

## Compliance Catalog
- `GET /api/compliance/rules?vendor=&implementation_status=` — List implemented and planned rules.
- `GET /api/compliance/summary` — Rule counts, vendor averages, and CIS/NIST scope disclaimer.

## AI Security Analyst
- `POST /api/ai/explain/{finding_id}` — Generate structured finding explanation (`gemini` or `deterministic_fallback`).
- `POST /api/ai/audit-summary/{audit_id}` — Generate structured executive audit summary and persist on audit.
- `GET /api/ai/recommendations?audit_id=` — List stored AI recommendations.

## Reports
- `POST /api/reports/generate/{audit_id}` — Generate ReportLab PDF compliance report (`201`).
- `GET /api/reports` — List generated reports.
- `GET /api/reports/{id}/download` — Stream PDF (`application/pdf`) securely via authenticated download.
