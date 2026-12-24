"""Common normalized multi-vendor network configuration schema.

Both Cisco IOS and Fortinet FortiGate parsers emit instances of NormalizedConfig
so the deterministic compliance engine evaluates rules consistently across vendors
while preserving source line references and vendor-specific evidence.
"""

from typing import Literal
from pydantic import BaseModel, Field


class SourceLine(BaseModel):
    line_number: int | None = None
    text: str = ""


class NormalizedInterface(BaseModel):
    name: str
    description: str | None = None
    ip_address: str | None = None
    subnet_mask: str | None = None
    admin_status: Literal["up", "down", "unknown"] = "unknown"
    allowed_access: list[str] = Field(default_factory=list)
    access_group_in: str | None = None
    access_group_out: str | None = None
    is_unused_candidate: bool = False
    line_number: int | None = None


class NormalizedSSHConfig(BaseModel):
    enabled: bool | None = None  # None => UNKNOWN
    version: int | None = None
    port: int | None = None
    timeout_seconds: int | None = None
    strong_crypto: bool | None = None
    restricted_access_acl: str | None = None
    vty_ssh_only: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedTelnetConfig(BaseModel):
    enabled: bool | None = None  # None => UNKNOWN
    exposure_points: list[str] = Field(default_factory=list)
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedAAAConfig(BaseModel):
    new_model_enabled: bool | None = None
    auth_configured: bool | None = None
    two_factor_enabled: bool | None = None
    admin_accounts: list[dict] = Field(default_factory=list)
    unrestricted_admins: list[str] = Field(default_factory=list)
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedPasswordControls(BaseModel):
    service_password_encryption: bool | None = None
    password_policy_enabled: bool | None = None
    enable_secret_configured: bool | None = None
    legacy_enable_password_present: bool | None = None
    weak_plaintext_passwords: list[SourceLine] = Field(default_factory=list)
    min_length: int | None = None
    complexity_enforced: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedACLRule(BaseModel):
    name: str
    acl_type: str = "standard"
    entries: list[str] = Field(default_factory=list)
    has_explicit_deny: bool = False
    overly_permissive: bool = False
    line_number: int | None = None


class NormalizedFirewallPolicy(BaseModel):
    policy_id: str
    name: str | None = None
    src_intf: str | None = None
    dst_intf: str | None = None
    src_addr: list[str] = Field(default_factory=list)
    dst_addr: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    action: str = "unknown"
    log_traffic: str | None = None
    utm_enabled: bool | None = None
    security_profiles: list[str] = Field(default_factory=list)
    overly_permissive: bool = False
    line_number: int | None = None


class NormalizedSNMPConfig(BaseModel):
    enabled: bool | None = None
    v1_v2c_enabled: bool | None = None
    v3_secure_enabled: bool | None = None
    insecure_communities: list[SourceLine] = Field(default_factory=list)
    access_restricted: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedLoggingConfig(BaseModel):
    enabled: bool | None = None
    syslog_configured: bool | None = None
    syslog_hosts: list[str] = Field(default_factory=list)
    buffered_enabled: bool | None = None
    memory_logging_enabled: bool | None = None
    timestamps_enabled: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedUnusedServices(BaseModel):
    http_server_enabled: bool | None = None
    https_server_enabled: bool | None = None
    tcp_small_servers: bool | None = None
    udp_small_servers: bool | None = None
    finger_enabled: bool | None = None
    source_route_enabled: bool | None = None
    cdp_enabled: bool | None = None
    pad_enabled: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedAdminAccess(BaseModel):
    vty_access_class_applied: bool | None = None
    vty_lines: list[dict] = Field(default_factory=list)
    exec_timeout_configured: bool | None = None
    trusted_hosts_enforced: bool | None = None
    http_admin_exposed: bool | None = None
    banner_configured: bool | None = None
    evidence: list[SourceLine] = Field(default_factory=list)


class NormalizedConfig(BaseModel):
    vendor: Literal["cisco_ios", "fortinet_fortigate"]
    os_version: str | None = None
    hostname: str | None = None
    line_count: int = 0
    interfaces: list[NormalizedInterface] = Field(default_factory=list)
    ssh: NormalizedSSHConfig = Field(default_factory=NormalizedSSHConfig)
    telnet: NormalizedTelnetConfig = Field(default_factory=NormalizedTelnetConfig)
    aaa: NormalizedAAAConfig = Field(default_factory=NormalizedAAAConfig)
    password_controls: NormalizedPasswordControls = Field(default_factory=NormalizedPasswordControls)
    acls: list[NormalizedACLRule] = Field(default_factory=list)
    firewall_policies: list[NormalizedFirewallPolicy] = Field(default_factory=list)
    security_profiles: list[str] = Field(default_factory=list)
    snmp: NormalizedSNMPConfig = Field(default_factory=NormalizedSNMPConfig)
    logging: NormalizedLoggingConfig = Field(default_factory=NormalizedLoggingConfig)
    unused_services: NormalizedUnusedServices = Field(default_factory=NormalizedUnusedServices)
    admin_access: NormalizedAdminAccess = Field(default_factory=NormalizedAdminAccess)
    parser_notes: list[str] = Field(default_factory=list)
