"""Tests for vendor detection, Cisco IOS parser, and Fortinet FortiGate parser."""

from pathlib import Path

from app.parsers import detect_vendor, parse_cisco_ios, parse_fortinet_fortigate

SAMPLES = Path(__file__).resolve().parent.parent.parent / "sample-configs"


def test_vendor_detection_cisco():
    text = (SAMPLES / "cisco" / "core-sw-01-insecure.cfg").read_text(encoding="utf-8")
    res = detect_vendor(text)
    assert res.vendor == "cisco_ios"
    assert res.confidence == "high"


def test_vendor_detection_fortinet():
    text = (SAMPLES / "fortinet" / "fg-perimeter-01-insecure.conf.txt").read_text(encoding="utf-8")
    res = detect_vendor(text)
    assert res.vendor == "fortinet_fortigate"
    assert res.confidence == "high"


def test_vendor_detection_unknown():
    res = detect_vendor("hello world this is just random text with no router config")
    assert res.vendor == "unknown"
    assert res.confidence == "low"


def test_cisco_insecure_parser_extracts_normalized_fields():
    text = (SAMPLES / "cisco" / "core-sw-01-insecure.cfg").read_text(encoding="utf-8")
    norm = parse_cisco_ios(text)

    assert norm.vendor == "cisco_ios"
    assert norm.hostname == "HQ-CORE-SW01"
    assert norm.telnet.enabled is True
    assert len(norm.telnet.evidence) >= 1
    assert norm.telnet.evidence[0].line_number is not None
    assert norm.aaa.new_model_enabled is False
    assert norm.password_controls.legacy_enable_password_present is True
    assert norm.password_controls.service_password_encryption is False
    assert norm.snmp.v1_v2c_enabled is True
    assert norm.unused_services.http_server_enabled is True
    assert norm.unused_services.tcp_small_servers is True
    assert len(norm.interfaces) >= 4
    # TextFSM extracted interface description and IP
    gi01 = next(i for i in norm.interfaces if i.name == "GigabitEthernet0/1")
    assert gi01.ip_address == "10.10.0.2"
    assert gi01.admin_status == "up"
    gi04 = next(i for i in norm.interfaces if i.name == "GigabitEthernet0/4")
    assert gi04.admin_status == "down"


def test_cisco_hardened_parser():
    text = (SAMPLES / "cisco" / "edge-rtr-02-hardened.cfg").read_text(encoding="utf-8")
    norm = parse_cisco_ios(text)
    assert norm.hostname == "HQ-EDGE-RTR02"
    assert norm.telnet.enabled is False
    assert norm.ssh.version == 2
    assert norm.ssh.vty_ssh_only is True
    assert norm.aaa.new_model_enabled is True
    assert norm.snmp.v3_secure_enabled is True
    assert norm.logging.syslog_configured is True
    assert "10.200.10.50" in norm.logging.syslog_hosts
    assert len(norm.acls) >= 2


def test_fortinet_insecure_parser():
    text = (SAMPLES / "fortinet" / "fg-perimeter-01-insecure.conf.txt").read_text(encoding="utf-8")
    norm = parse_fortinet_fortigate(text)
    assert norm.vendor == "fortinet_fortigate"
    assert norm.hostname == "FG-PERIMETER-01"
    assert norm.telnet.enabled is True
    assert norm.ssh.strong_crypto is False
    assert norm.password_controls.password_policy_enabled is False
    assert norm.snmp.v1_v2c_enabled is True
    assert norm.logging.enabled is False
    assert len(norm.firewall_policies) == 2
    assert all(p.overly_permissive for p in norm.firewall_policies)
    assert "contractor" in norm.aaa.unrestricted_admins


def test_fortinet_hardened_parser():
    text = (SAMPLES / "fortinet" / "fg-branch-02-hardened.cfg").read_text(encoding="utf-8")
    norm = parse_fortinet_fortigate(text)
    assert norm.hostname == "FG-BRANCH-02"
    assert norm.telnet.enabled is False
    assert norm.ssh.enabled is True
    assert norm.ssh.strong_crypto is True
    assert norm.password_controls.password_policy_enabled is True
    assert norm.password_controls.min_length == 14
    assert norm.snmp.v3_secure_enabled is True
    assert norm.logging.syslog_configured is True
    assert norm.admin_access.trusted_hosts_enforced is True
    assert len(norm.security_profiles) >= 3
