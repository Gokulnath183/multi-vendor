"""Idempotent database seeding for compliance rules, demo analyst user, and sample fixtures."""

import hashlib
import logging
import shutil
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.compliance.rules.catalog import RULE_CATALOG
from app.config import BASE_DIR, get_settings
from app.core.security import hash_password
from app.models.compliance_rule import ComplianceRule
from app.models.configuration import UploadedConfiguration
from app.models.device import Device
from app.models.user import User
from app.parsers import detect_vendor, parse_configuration
from app.services.audit_service import run_security_audit
from app.services.report_service import generate_pdf_report

logger = logging.getLogger(__name__)


def seed_compliance_rules(db: Session) -> None:
    """Upsert all compliance rules into SQLite so catalog stays synchronized."""
    for rule_def in RULE_CATALOG:
        existing = db.query(ComplianceRule).filter(ComplianceRule.id == rule_def.id).first()
        if not existing:
            db.add(
                ComplianceRule(
                    id=rule_def.id,
                    name=rule_def.name,
                    category=rule_def.category,
                    description=rule_def.description,
                    vendor_applicability=rule_def.vendor_applicability,
                    severity=rule_def.severity,
                    compliance_reference=rule_def.compliance_reference,
                    evaluation_logic=rule_def.evaluation_logic,
                    remediation_guidance=rule_def.remediation_guidance,
                    implementation_status=rule_def.implementation_status,
                    is_enabled=True,
                )
            )
    db.commit()


def seed_demo_data(db: Session) -> None:
    """Seed demo analyst account, sample Cisco/Fortinet devices, real sample configs, audits, and a sample PDF."""
    settings = get_settings()
    seed_compliance_rules(db)

    if not settings.SEED_DEMO_DATA:
        return

    demo_user = db.query(User).filter(User.email == settings.DEMO_ADMIN_EMAIL.lower()).first()
    if not demo_user:
        demo_user = User(
            email=settings.DEMO_ADMIN_EMAIL.lower(),
            full_name="Security Compliance Lead",
            password_hash=hash_password(settings.DEMO_ADMIN_PASSWORD),
            role="admin",
        )
        db.add(demo_user)
        db.commit()
        db.refresh(demo_user)

    # Only seed sample devices/audits if database has no devices yet
    if db.query(Device).count() > 0:
        return

    samples_root = BASE_DIR.parent / "sample-configs"
    fixtures = [
        {
            "name": "HQ-CORE-SW01",
            "vendor": "cisco_ios",
            "device_type": "Core Switch",
            "management_ip": "10.10.1.1",
            "location": "HQ Data Center - Rack A2",
            "description": "Simulated Cisco Catalyst IOS core switch (baseline insecure sample for auditing demo).",
            "file": samples_root / "cisco" / "core-sw-01-insecure.cfg",
        },
        {
            "name": "HQ-EDGE-RTR02",
            "vendor": "cisco_ios",
            "device_type": "Edge Router",
            "management_ip": "198.51.100.2",
            "location": "HQ Data Center - DMZ Cage",
            "description": "Simulated hardened Cisco IOS edge router reference configuration.",
            "file": samples_root / "cisco" / "edge-rtr-02-hardened.cfg",
        },
        {
            "name": "FG-PERIMETER-01",
            "vendor": "fortinet_fortigate",
            "device_type": "Perimeter Firewall",
            "management_ip": "203.0.113.2",
            "location": "Primary Internet Edge",
            "description": "Simulated Fortinet FortiGate 100F firewall (baseline insecure sample for auditing demo).",
            "file": samples_root / "fortinet" / "fg-perimeter-01-insecure.conf.txt",
        },
        {
            "name": "FG-BRANCH-02",
            "vendor": "fortinet_fortigate",
            "device_type": "Branch Firewall",
            "management_ip": "198.51.100.14",
            "location": "Mumbai Branch Office",
            "description": "Simulated hardened Fortinet FortiGate 60F branch firewall.",
            "file": samples_root / "fortinet" / "fg-branch-02-hardened.cfg",
        },
    ]

    for item in fixtures:
        device = Device(
            name=item["name"],
            vendor=item["vendor"],
            device_type=item["device_type"],
            management_ip=item["management_ip"],
            location=item["location"],
            status="pending_audit",
            description=item["description"],
        )
        db.add(device)
        db.commit()
        db.refresh(device)

        src: Path = item["file"]
        if not src.exists():
            logger.warning("Sample fixture not found: %s", src)
            continue

        raw_bytes = src.read_bytes()
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        ext = src.suffix.lower() or ".cfg"
        stored_name = f"seed_{uuid.uuid4().hex[:12]}{ext}"
        dst = settings.upload_path / stored_name
        shutil.copyfile(src, dst)

        detection = detect_vendor(raw_text)
        normalized = parse_configuration(raw_text, item["vendor"])

        cfg = UploadedConfiguration(
            device_id=device.id,
            uploaded_by=demo_user.id,
            original_filename=src.name,
            stored_filename=stored_name,
            storage_path=str(dst),
            file_size_bytes=len(raw_bytes),
            sha256_hash=hashlib.sha256(raw_bytes).hexdigest(),
            detected_vendor=detection.vendor,
            vendor=item["vendor"],
            detection_confidence=detection.confidence,
            hostname_detected=normalized.hostname,
            normalized_json=normalized.model_dump(),
            preview_text="\n".join(raw_text.splitlines()[:120]),
            line_count=len(raw_text.splitlines()),
        )
        db.add(cfg)
        db.commit()
        db.refresh(cfg)

        audit = run_security_audit(db, cfg, triggered_by_user_id=demo_user.id)
        if item["name"] == "HQ-CORE-SW01":
            try:
                generate_pdf_report(db, audit)
            except Exception as exc:
                logger.warning("Skipping initial sample PDF generation: %s", exc)

    logger.info("Seeded compliance rules, demo analyst account, 4 sample devices, configs, and real deterministic audits.")
