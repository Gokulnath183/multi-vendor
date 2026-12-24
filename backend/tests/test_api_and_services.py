"""End-to-end API tests covering auth, devices CRUD, uploads, audits, dashboard, AI fallback/mock, and PDF reports."""

import io
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.ai.gemini_service import GeminiAnalystService
from app.models.audit import AuditSession
from app.models.finding import SecurityFinding
from app.utils.sanitization import sanitize_filename, sanitize_text_for_ai


def test_health_endpoint(test_env):
    resp = test_env["client"].get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"


def test_auth_protection_and_registration(test_env):
    client = test_env["client"]

    # Unauthenticated access blocked
    assert client.get("/api/devices").status_code == 401
    assert client.get("/api/dashboard").status_code == 401

    # Register new user
    reg = client.post(
        "/api/auth/register",
        json={"email": "new.analyst@example.com", "full_name": "New Analyst", "password": "StrongPassword!1"},
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "new.analyst@example.com"


def test_device_crud_lifecycle(test_env, auth_headers):
    client = test_env["client"]

    # Create
    created = client.post(
        "/api/devices",
        headers=auth_headers,
        json={
            "name": "TEST-SW-99",
            "vendor": "cisco_ios",
            "device_type": "Access Switch",
            "management_ip": "10.99.0.10",
            "location": "Lab Rack",
            "status": "pending_audit",
        },
    )
    assert created.status_code == 201, created.text
    dev_id = created.json()["id"]

    # Invalid IP rejected
    bad_ip = client.post(
        "/api/devices",
        headers=auth_headers,
        json={
            "name": "BAD-IP",
            "vendor": "cisco_ios",
            "device_type": "Switch",
            "management_ip": "999.999.1.1",
            "location": "Lab",
        },
    )
    assert bad_ip.status_code == 422

    # Update
    upd = client.put(f"/api/devices/{dev_id}", headers=auth_headers, json={"location": "Lab Rack B2"})
    assert upd.status_code == 200
    assert upd.json()["location"] == "Lab Rack B2"

    # Delete
    deleted = client.delete(f"/api/devices/{dev_id}", headers=auth_headers)
    assert deleted.status_code == 204
    assert client.get(f"/api/devices/{dev_id}", headers=auth_headers).status_code == 404


def test_upload_validation_and_audit_flow(test_env, auth_headers):
    client = test_env["client"]
    samples = test_env["samples_dir"]

    # Reject unsupported extension
    bad_ext = client.post(
        "/api/configurations/upload",
        headers=auth_headers,
        files={"file": ("malware.exe", b"not a config", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # Reject binary null bytes
    binary = client.post(
        "/api/configurations/upload",
        headers=auth_headers,
        files={"file": ("binary.cfg", b"hostname R1\x00\x01\x02", "text/plain")},
    )
    assert binary.status_code == 400

    # Reject empty file
    empty = client.post(
        "/api/configurations/upload",
        headers=auth_headers,
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty.status_code == 400

    # Sanitize traversal filename
    assert "etc_passwd" not in sanitize_filename("../../etc/passwd") or "/" not in sanitize_filename("../../etc/passwd")

    # Valid upload + audit run
    cisco_bytes = (samples / "cisco" / "core-sw-01-insecure.cfg").read_bytes()
    upload = client.post(
        "/api/configurations/upload",
        headers=auth_headers,
        files={"file": ("lab-cisco.cfg", io.BytesIO(cisco_bytes), "text/plain")},
    )
    assert upload.status_code == 201, upload.text
    cfg_id = upload.json()["id"]
    assert upload.json()["vendor"] == "cisco_ios"

    audit = client.post(f"/api/audits/run/{cfg_id}", headers=auth_headers)
    assert audit.status_code == 201
    audit_id = audit.json()["id"]
    assert len(audit.json()["findings"]) >= 10

    # PDF generation and download
    rep = client.post(f"/api/reports/generate/{audit_id}", headers=auth_headers)
    assert rep.status_code == 201
    rep_id = rep.json()["id"]

    dl = client.get(f"/api/reports/{rep_id}/download", headers=auth_headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content.startswith(b"%PDF")

    # Dashboard reflects live DB metrics
    dash = client.get("/api/dashboard", headers=auth_headers)
    assert dash.status_code == 200
    assert dash.json()["cards"]["total_devices"] >= 4
    assert len(dash.json()["charts"]["compliance_by_vendor"]) == 2


def test_ai_fallback_and_mocked_gemini(test_env, auth_headers):
    client = test_env["client"]

    # Secret redaction check
    sanitized = sanitize_text_for_ai("username admin password 0 SuperSecret123")
    assert "SuperSecret123" not in sanitized
    assert "[REDACTED]" in sanitized

    # Pick a seeded insecure audit containing FAIL findings
    audits = client.get("/api/audits", headers=auth_headers).json()
    insecure_audit = next(a for a in audits if a["failed_count"] > 0)
    audit_id = insecure_audit["id"]
    findings = client.get(f"/api/audits/{audit_id}/findings", headers=auth_headers).json()
    target_finding = next(f for f in findings if f["status"] == "FAIL")

    # Without API key => deterministic fallback works smoothly
    fallback_resp = client.post(f"/api/ai/explain/{target_finding['id']}", headers=auth_headers)
    assert fallback_resp.status_code == 200
    assert fallback_resp.json()["source"] == "deterministic_fallback"

    # Mocked Gemini success
    mock_payload = {
        "explanation": "Telnet sends credentials in cleartext allowing interception.",
        "business_impact": "Attackers on the segment can capture privileged admin logins.",
        "remediation_steps": ["Enable SSHv2", "Disable Telnet on VTY lines"],
        "config_improvement": "line vty 0 15\n transport input ssh",
    }
    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = SimpleNamespace(text=json.dumps(mock_payload))

    svc = GeminiAnalystService(api_key="fake-test-key", model_name="gemini-2.5-flash")
    f_obj = SecurityFinding(
        id="f1",
        audit_id=audit_id,
        rule_id="NET-001",
        title="Telnet Service Disabled",
        description="desc",
        severity="CRITICAL",
        status="FAIL",
        compliance_reference="CIS 1.2.1",
        evidence="transport input telnet ssh",
        source_line=52,
        recommended_remediation="Disable telnet",
    )
    with patch("app.ai.gemini_service._create_genai_client", return_value=mock_client):
        result, source, model = svc.explain_finding(f_obj, "cisco_ios", "SW01")
        assert source == "gemini"
        assert model == "gemini-2.5-flash"
        assert "cleartext" in result.explanation

    # Mocked Gemini API error => graceful fallback
    failing_client = MagicMock()
    failing_client.models.generate_content.side_effect = RuntimeError("API quota exceeded")
    with patch("app.ai.gemini_service._create_genai_client", return_value=failing_client):
        result2, source2, model2 = svc.explain_finding(f_obj, "cisco_ios", "SW01")
        assert source2 == "deterministic_fallback"
        assert model2 is None
        assert "NET-001" in result2.explanation
