"""Vendor configuration format detector for Cisco IOS and Fortinet FortiGate."""

import re
from dataclasses import dataclass


@dataclass
class DetectionResult:
    vendor: str  # "cisco_ios" | "fortinet_fortigate" | "unknown"
    confidence: str  # "high" | "medium" | "low"
    cisco_score: int
    fortinet_score: int
    matched_signals: list[str]


_CISCO_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("IOS version directive", re.compile(r"(?m)^version\s+\d+\.\d+"), 3),
    ("Cisco hostname directive", re.compile(r"(?m)^hostname\s+\S+"), 2),
    ("Cisco line vty block", re.compile(r"(?m)^line\s+vty\s+\d+"), 3),
    ("Cisco interface block", re.compile(r"(?m)^interface\s+(?:GigabitEthernet|FastEthernet|TenGigabitEthernet|Ethernet|Loopback|Vlan|Serial|Port-channel)"), 3),
    ("Cisco ip access-list", re.compile(r"(?m)^ip\s+access-list\s+(?:standard|extended)"), 2),
    ("Cisco aaa new-model", re.compile(r"(?m)^(?:no\s+)?aaa\s+new-model"), 2),
    ("Cisco snmp-server", re.compile(r"(?m)^snmp-server\s+"), 2),
    ("Cisco service directive", re.compile(r"(?m)^(?:no\s+)?service\s+\S+"), 1),
    ("Cisco end marker", re.compile(r"(?m)^end\s*$"), 1),
]

_FORTINET_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("FortiGate config-version header", re.compile(r"(?m)^#config-version=FG"), 5),
    ("FortiOS config system global", re.compile(r"(?m)^config\s+system\s+global\b"), 4),
    ("FortiOS config system interface", re.compile(r"(?m)^config\s+system\s+interface\b"), 3),
    ("FortiOS config firewall policy", re.compile(r"(?m)^config\s+firewall\s+policy\b"), 4),
    ("FortiOS config system admin", re.compile(r"(?m)^config\s+system\s+admin\b"), 3),
    ("FortiOS set allowaccess", re.compile(r"(?m)^\s*set\s+allowaccess\b"), 2),
    ("FortiOS edit/next block", re.compile(r"(?m)^\s*edit\s+(?:\".+\"|\d+)\s*$"), 2),
    ("FortiOS log syslogd setting", re.compile(r"(?m)^config\s+log\s+syslogd"), 2),
]


def detect_vendor(content: str) -> DetectionResult:
    """Heuristically identify whether a configuration text is Cisco IOS or Fortinet FortiGate."""
    cisco_score = 0
    fortinet_score = 0
    cisco_signals: list[str] = []
    fortinet_signals: list[str] = []

    for label, pattern, weight in _CISCO_PATTERNS:
        if pattern.search(content):
            cisco_score += weight
            cisco_signals.append(label)

    for label, pattern, weight in _FORTINET_PATTERNS:
        if pattern.search(content):
            fortinet_score += weight
            fortinet_signals.append(label)

    if cisco_score == 0 and fortinet_score == 0:
        return DetectionResult("unknown", "low", 0, 0, [])

    if fortinet_score > cisco_score:
        diff = fortinet_score - cisco_score
        confidence = "high" if fortinet_score >= 6 and diff >= 3 else ("medium" if fortinet_score >= 3 else "low")
        return DetectionResult("fortinet_fortigate", confidence, cisco_score, fortinet_score, fortinet_signals)

    if cisco_score > fortinet_score:
        diff = cisco_score - fortinet_score
        confidence = "high" if cisco_score >= 6 and diff >= 3 else ("medium" if cisco_score >= 3 else "low")
        return DetectionResult("cisco_ios", confidence, cisco_score, fortinet_score, cisco_signals)

    return DetectionResult("unknown", "low", cisco_score, fortinet_score, cisco_signals + fortinet_signals)
