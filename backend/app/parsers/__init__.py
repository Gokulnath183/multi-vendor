"""Parser dispatcher exporting vendor detection and parsing helpers."""

from app.parsers.cisco_parser import parse_cisco_ios
from app.parsers.detector import DetectionResult, detect_vendor
from app.parsers.fortinet_parser import parse_fortinet_fortigate
from app.schemas.normalized_config import NormalizedConfig


def parse_configuration(content: str, vendor: str) -> NormalizedConfig:
    """Dispatch configuration text to the appropriate vendor parser."""
    if vendor == "cisco_ios":
        return parse_cisco_ios(content)
    if vendor == "fortinet_fortigate":
        return parse_fortinet_fortigate(content)
    raise ValueError(f"Unsupported vendor '{vendor}'. Expected 'cisco_ios' or 'fortinet_fortigate'.")


__all__ = ["DetectionResult", "detect_vendor", "parse_cisco_ios", "parse_fortinet_fortigate", "parse_configuration"]
