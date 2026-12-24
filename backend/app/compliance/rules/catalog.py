"""Deterministic security compliance rule metadata catalog and evaluators.

Reference frameworks: CIS Cisco IOS Benchmark, CIS FortiGate Benchmark, and NIST SP 800-53 Rev.5.
IMPORTANT: This catalog implements a focused subset of technical checks and explicitly lists
planned/unimplemented framework requirements. It does not claim full CIS or NIST certification.
"""

from dataclasses import dataclass
from typing import Callable

from app.schemas.normalized_config import NormalizedConfig


@dataclass
class RuleEvalResult:
    status: str  # PASS | FAIL | WARNING | NOT_APPLICABLE | UNKNOWN
    evidence: str
    source_line: int | None = None


@dataclass
class RuleDefinition:
    id: str
    name: str
    category: str
    description: str
    vendor_applicability: list[str]
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    compliance_reference: str
    evaluation_logic: str
    remediation_guidance: str
    implementation_status: str = "implemented"  # implemented | planned
    evaluator: Callable[[NormalizedConfig], RuleEvalResult] | None = None


def _eval_telnet_disabled(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.telnet.enabled is None:
        return RuleEvalResult(
            "UNKNOWN",
            "Could not determine whether Telnet is disabled from the provided configuration (missing transport/allowaccess directives).",
        )
    if cfg.telnet.enabled:
        ev = cfg.telnet.evidence[0] if cfg.telnet.evidence else None
        pts = ", ".join(cfg.telnet.exposure_points) if cfg.telnet.exposure_points else "management interface"
        return RuleEvalResult(
            "FAIL",
            f"Telnet is enabled on {pts}. ({ev.text if ev else 'unencrypted management detected'})",
            ev.line_number if ev else None,
        )
    return RuleEvalResult("PASS", "No active Telnet administrative access detected on management interfaces/VTY lines.")


def _eval_ssh_enabled(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.vendor == "cisco_ios":
        if cfg.ssh.enabled is None and cfg.ssh.vty_ssh_only is None:
            return RuleEvalResult("UNKNOWN", "SSH version or VTY transport input directives were not present in configuration.")
        issues = []
        line_no = cfg.ssh.evidence[0].line_number if cfg.ssh.evidence else None
        if cfg.ssh.version is not None and cfg.ssh.version < 2:
            issues.append(f"SSH version {cfg.ssh.version} configured instead of SSHv2")
        elif cfg.ssh.version is None:
            issues.append("SSHv2 is not explicitly pinned via 'ip ssh version 2'")
        if cfg.ssh.vty_ssh_only is False:
            issues.append("Not all VTY lines restrict transport input strictly to SSH")
        if issues:
            return RuleEvalResult("FAIL", "; ".join(issues) + ".", line_no)
        return RuleEvalResult("PASS", f"SSHv{cfg.ssh.version or 2} enabled and enforced as exclusive VTY transport.", line_no)

    # Fortinet FortiGate
    if cfg.ssh.enabled is None:
        return RuleEvalResult("UNKNOWN", "Interface allowaccess directives could not be determined for SSH.")
    line_no = cfg.ssh.evidence[0].line_number if cfg.ssh.evidence else None
    if not cfg.ssh.enabled:
        return RuleEvalResult("WARNING", "SSH administrative access is not enabled on any interface; verify out-of-band management path.", line_no)
    if cfg.ssh.strong_crypto is False:
        return RuleEvalResult("FAIL", "SSH access is enabled while global 'strong-crypto' is disabled.", line_no)
    if cfg.ssh.strong_crypto is None:
        return RuleEvalResult("WARNING", "SSH is enabled, but 'strong-crypto' setting is absent/unknown.", line_no)
    return RuleEvalResult("PASS", f"SSH enabled with strong-crypto active (port {cfg.ssh.port or 22}).", line_no)


def _eval_password_controls(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.vendor == "cisco_ios":
        issues = []
        line_no = None
        if cfg.password_controls.legacy_enable_password_present:
            ev = cfg.password_controls.weak_plaintext_passwords[0] if cfg.password_controls.weak_plaintext_passwords else None
            issues.append("Legacy 'enable password' detected")
            line_no = ev.line_number if ev else line_no
        if cfg.password_controls.service_password_encryption is False:
            issues.append("'no service password-encryption' is active")
            for ev in cfg.password_controls.evidence:
                if "no service password-encryption" in ev.text:
                    line_no = line_no or ev.line_number
        if len(cfg.password_controls.weak_plaintext_passwords) > (1 if cfg.password_controls.legacy_enable_password_present else 0):
            issues.append("Weak/plaintext local user password entry detected")
        if issues:
            return RuleEvalResult("FAIL", "; ".join(issues) + ".", line_no)
        if cfg.password_controls.enable_secret_configured and cfg.password_controls.service_password_encryption:
            ev = cfg.password_controls.evidence[0] if cfg.password_controls.evidence else None
            return RuleEvalResult("PASS", "Strong 'enable secret' and 'service password-encryption' are enabled.", ev.line_number if ev else None)
        return RuleEvalResult(
            "UNKNOWN",
            "Insufficient password configuration directives to verify strong password hashing and encryption.",
        )

    # Fortinet FortiGate
    pp = cfg.password_controls
    if pp.password_policy_enabled is None:
        return RuleEvalResult("UNKNOWN", "No 'config system password-policy' block detected; state cannot be verified.")
    ev = pp.evidence[0] if pp.evidence else None
    if not pp.password_policy_enabled:
        return RuleEvalResult("FAIL", "FortiGate password-policy is explicitly disabled.", ev.line_number if ev else None)
    if pp.min_length is not None and pp.min_length < 12:
        return RuleEvalResult("WARNING", f"Password policy enabled, but minimum length is {pp.min_length} (recommended >= 12).", ev.line_number if ev else None)
    if pp.complexity_enforced is False:
        return RuleEvalResult("WARNING", "Password policy enabled, but full character complexity requirements are incomplete.", ev.line_number if ev else None)
    return RuleEvalResult("PASS", f"Password policy enabled (min-length: {pp.min_length or 'default'}, complexity enforced).", ev.line_number if ev else None)


def _eval_unnecessary_services(cfg: NormalizedConfig) -> RuleEvalResult:
    u = cfg.unused_services
    findings = []
    first_line = u.evidence[0].line_number if u.evidence else None
    if u.http_server_enabled is True:
        findings.append("unencrypted HTTP server/admin enabled")
    if u.tcp_small_servers is True:
        findings.append("TCP small-servers enabled")
    if u.udp_small_servers is True:
        findings.append("UDP small-servers enabled")
    if u.finger_enabled is True:
        findings.append("Finger service enabled")
    if u.source_route_enabled is True:
        findings.append("IP source routing enabled")
    if u.pad_enabled is True:
        findings.append("PAD service enabled")
    if u.cdp_enabled is True:
        findings.append("CDP discovery enabled globally")

    if findings:
        return RuleEvalResult("FAIL", "Unnecessary or insecure services detected: " + ", ".join(findings) + ".", first_line)

    if cfg.vendor == "cisco_ios":
        checked = [u.http_server_enabled, u.tcp_small_servers, u.udp_small_servers, u.finger_enabled, u.source_route_enabled]
        if all(v is None for v in checked):
            return RuleEvalResult("UNKNOWN", "No explicit service hardening directives found to confirm unused services are disabled.")
        return RuleEvalResult("PASS", "Legacy/insecure services (HTTP, small-servers, finger, source-route) are disabled.", first_line)

    if u.http_server_enabled is None:
        return RuleEvalResult("UNKNOWN", "Interface service flags were missing; HTTP administrative exposure could not be verified.")
    return RuleEvalResult("PASS", "Unencrypted HTTP administrative access is disabled on all parsed interfaces.")


def _eval_admin_access_restricted(cfg: NormalizedConfig) -> RuleEvalResult:
    a = cfg.admin_access
    if cfg.vendor == "cisco_ios":
        if a.vty_access_class_applied is None:
            return RuleEvalResult("UNKNOWN", "No VTY line blocks found to confirm administrative ACL restrictions.")
        if not a.vty_access_class_applied:
            ev = next((e for e in cfg.telnet.evidence), None)
            line_no = a.vty_lines[0]["line_number"] if a.vty_lines else (ev.line_number if ev else None)
            return RuleEvalResult("FAIL", "One or more VTY lines lack an inbound 'access-class' management ACL restriction.", line_no)
        if a.exec_timeout_configured is False:
            return RuleEvalResult("WARNING", "VTY access-class is applied, but exec-timeout is disabled (0 0) or incomplete.")
        return RuleEvalResult("PASS", "All VTY lines enforce inbound access-class restrictions and session timeouts.", a.vty_lines[0]["line_number"] if a.vty_lines else None)

    # Fortinet FortiGate
    if not cfg.aaa.admin_accounts:
        return RuleEvalResult("UNKNOWN", "No 'config system admin' entries found; trusted-host restrictions cannot be verified.")
    if cfg.aaa.unrestricted_admins:
        ev = next((e for e in a.evidence if "trusthost" in e.text), None)
        return RuleEvalResult(
            "FAIL",
            f"Admin accounts without trusted-host restrictions: {', '.join(cfg.aaa.unrestricted_admins)}.",
            ev.line_number if ev else None,
        )
    if a.exec_timeout_configured is False:
        return RuleEvalResult("WARNING", "Admin trusted hosts are configured, but global admintimeout exceeds 15 minutes.")
    return RuleEvalResult("PASS", "All administrative accounts enforce trusted-host IP restrictions.")


def _eval_access_control_policies(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.vendor == "cisco_ios":
        if not cfg.acls:
            return RuleEvalResult("FAIL", "No IP access control lists (ACLs) are defined to restrict traffic or management access.")
        permissive = [a for a in cfg.acls if a.overly_permissive]
        if permissive:
            return RuleEvalResult(
                "WARNING",
                f"Overly permissive ACL entries found in: {', '.join(a.name for a in permissive)}.",
                permissive[0].line_number,
            )
        without_deny = [a for a in cfg.acls if not a.has_explicit_deny]
        if without_deny:
            return RuleEvalResult(
                "WARNING",
                f"ACLs missing explicit deny-and-log tail entry: {', '.join(a.name for a in without_deny)}.",
                without_deny[0].line_number,
            )
        return RuleEvalResult("PASS", f"{len(cfg.acls)} ACL(s) configured with explicit deny logging and no broad permit-any rules.", cfg.acls[0].line_number)

    # Fortinet FortiGate
    if not cfg.firewall_policies:
        return RuleEvalResult("UNKNOWN", "No 'config firewall policy' block detected in configuration.")
    no_log_accept = [p for p in cfg.firewall_policies if p.action == "accept" and (p.log_traffic in {None, "disable"})]
    if no_log_accept:
        return RuleEvalResult(
            "FAIL",
            f"Accept firewall policy missing traffic logging (IDs: {', '.join(p.policy_id for p in no_log_accept)}).",
            no_log_accept[0].line_number,
        )
    return RuleEvalResult("PASS", f"All {len(cfg.firewall_policies)} firewall policy entries include explicit traffic logging.", cfg.firewall_policies[0].line_number)


def _eval_snmp_secure(cfg: NormalizedConfig) -> RuleEvalResult:
    s = cfg.snmp
    if s.enabled is None:
        return RuleEvalResult("UNKNOWN", "No SNMP configuration directives detected; cannot verify whether SNMP is disabled or secured.")
    if s.enabled is False:
        return RuleEvalResult("PASS", "SNMP is explicitly disabled.")
    if s.insecure_communities or s.v1_v2c_enabled:
        ev = s.insecure_communities[0] if s.insecure_communities else (s.evidence[0] if s.evidence else None)
        return RuleEvalResult(
            "FAIL",
            f"Insecure SNMPv1/v2c community string(s) enabled ({len(s.insecure_communities)} found). Migrate to SNMPv3 authPriv.",
            ev.line_number if ev else None,
        )
    if s.v3_secure_enabled:
        ev = s.evidence[0] if s.evidence else None
        if s.access_restricted is False:
            return RuleEvalResult("WARNING", "SNMPv3 authPriv enabled, but management host restriction is missing.", ev.line_number if ev else None)
        return RuleEvalResult("PASS", "SNMPv3 with authentication and privacy (authPriv) is configured without legacy v1/v2c communities.", ev.line_number if ev else None)
    return RuleEvalResult("UNKNOWN", "SNMP is enabled, but neither secure SNMPv3 authPriv nor legacy v1/v2c settings were clearly identified.")


def _eval_logging_enabled(cfg: NormalizedConfig) -> RuleEvalResult:
    lg = cfg.logging
    if lg.enabled is False:
        ev = lg.evidence[0] if lg.evidence else None
        return RuleEvalResult("FAIL", "Centralized syslog / system logging is explicitly disabled.", ev.line_number if ev else None)
    if lg.enabled is None:
        return RuleEvalResult("FAIL", "No remote syslog or buffered/memory logging configuration was found.")
    ev = lg.evidence[0] if lg.evidence else None
    if lg.syslog_configured and lg.syslog_hosts:
        return RuleEvalResult("PASS", f"Remote syslog logging active (hosts: {', '.join(lg.syslog_hosts)}).", ev.line_number if ev else None)
    if lg.buffered_enabled or lg.memory_logging_enabled:
        return RuleEvalResult("WARNING", "Local logging is enabled, but remote SIEM/syslog forwarding is not configured.", ev.line_number if ev else None)
    return RuleEvalResult("UNKNOWN", "Logging state could not be fully verified from available configuration lines.")


def _eval_unused_interfaces(cfg: NormalizedConfig) -> RuleEvalResult:
    if not cfg.interfaces:
        return RuleEvalResult("UNKNOWN", "No interfaces parsed from configuration; unused/insecure interface review cannot complete.")
    candidates = [i for i in cfg.interfaces if i.is_unused_candidate]
    vlan1_active = [i for i in cfg.interfaces if i.name.lower() == "vlan1" and i.admin_status == "up" and i.ip_address]
    flagged = candidates + vlan1_active
    if flagged:
        names = ", ".join(f"{i.name} ({i.description or 'default VLAN'})" for i in flagged)
        return RuleEvalResult(
            "WARNING",
            f"Active interface(s) labeled unused/staging or default management VLAN require review: {names}.",
            flagged[0].line_number,
        )
    return RuleEvalResult("PASS", f"Reviewed {len(cfg.interfaces)} interface(s); no active unused/staging or IP-enabled VLAN1 ports detected.")


def _eval_firewall_least_privilege(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.vendor == "cisco_ios":
        return RuleEvalResult("NOT_APPLICABLE", "Dedicated zone firewall policy least-privilege rule applies primarily to FortiGate; Cisco ACLs are audited under NET-006.")
    if not cfg.firewall_policies:
        return RuleEvalResult("UNKNOWN", "No firewall policies found to evaluate least-privilege compliance.")
    broad = [p for p in cfg.firewall_policies if p.overly_permissive]
    if broad:
        details = ", ".join(f"ID {p.policy_id} ({p.name or 'unnamed'})" for p in broad)
        return RuleEvalResult(
            "FAIL",
            f"Overly permissive firewall policy using 'all'/'ALL' allow rules detected: {details}.",
            broad[0].line_number,
        )
    has_deny_tail = any(p.action == "deny" for p in cfg.firewall_policies)
    if not has_deny_tail:
        return RuleEvalResult("WARNING", "No explicit deny-all logging rule detected at end of policy base.")
    return RuleEvalResult("PASS", "Firewall policies scope source, destination, and services with explicit deny-all logging.", cfg.firewall_policies[0].line_number)


def _eval_aaa_controls(cfg: NormalizedConfig) -> RuleEvalResult:
    if cfg.vendor == "cisco_ios":
        if cfg.aaa.new_model_enabled is False:
            ev = cfg.aaa.evidence[0] if cfg.aaa.evidence else None
            return RuleEvalResult("FAIL", "AAA new-model is explicitly disabled ('no aaa new-model').", ev.line_number if ev else None)
        if cfg.aaa.new_model_enabled is None:
            return RuleEvalResult("UNKNOWN", "AAA configuration directives were not found in configuration.")
        if not cfg.aaa.auth_configured:
            return RuleEvalResult("WARNING", "AAA new-model is enabled, but explicit login authentication method list was not found.")
        return RuleEvalResult("PASS", "AAA new-model and login authentication controls are enabled.", cfg.aaa.evidence[0].line_number if cfg.aaa.evidence else None)

    # Fortinet FortiGate MFA / admin hygiene
    if not cfg.aaa.admin_accounts:
        return RuleEvalResult("UNKNOWN", "No FortiGate admin accounts parsed to evaluate MFA/AAA enforcement.")
    if cfg.aaa.two_factor_enabled:
        return RuleEvalResult("PASS", "Two-factor authentication is configured for administrative access.")
    return RuleEvalResult("WARNING", "No two-factor authentication (MFA) configuration detected on FortiGate admin accounts.", cfg.aaa.admin_accounts[0].get("line_number"))


RULE_CATALOG: list[RuleDefinition] = [
    RuleDefinition(
        id="NET-001",
        name="Telnet Service Disabled",
        category="Remote Access",
        description="Ensures unencrypted Telnet administrative access is disabled on all VTY lines and management interfaces.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="CRITICAL",
        compliance_reference="CIS Cisco IOS 1.2.1 / CIS FortiGate 2.1.4 / NIST SC-8",
        evaluation_logic="Checks VTY 'transport input' lines (Cisco) and interface 'allowaccess' tokens (FortiGate) for 'telnet' or 'all'.",
        remediation_guidance="Disable Telnet immediately. On Cisco IOS set 'transport input ssh' under line vty. On FortiGate remove 'telnet' from 'set allowaccess'.",
        evaluator=_eval_telnet_disabled,
    ),
    RuleDefinition(
        id="NET-002",
        name="SSH Enabled & Hardened",
        category="Remote Access",
        description="Verifies encrypted SSHv2 (or FortiOS strong-crypto SSH) is enabled and enforced for remote administration.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="HIGH",
        compliance_reference="CIS Cisco IOS 1.2.5 / NIST SC-8(1) / IA-5",
        evaluation_logic="Checks 'ip ssh version 2' and VTY SSH-only transport (Cisco) or interface SSH allowaccess plus 'strong-crypto enable' (FortiGate).",
        remediation_guidance="Enable SSHv2 ('ip ssh version 2' and 'transport input ssh') on Cisco IOS, or enable 'set strong-crypto enable' in FortiOS 'config system global'.",
        evaluator=_eval_ssh_enabled,
    ),
    RuleDefinition(
        id="NET-003",
        name="Strong Password Authentication Controls",
        category="Authentication",
        description="Ensures strong password hashing/encryption (Cisco) or password policy enforcement (FortiGate) with no weak plaintext credentials.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="CRITICAL",
        compliance_reference="CIS Cisco IOS 1.1.3 / CIS FortiGate 2.1.1 / NIST IA-5(1)",
        evaluation_logic="Flags legacy 'enable password', plaintext/type-7 user passwords, disabled password-encryption, or disabled/weak FortiGate password-policy.",
        remediation_guidance="Cisco: Enable 'service password-encryption', replace 'enable password' with 'enable secret', and use scrypt/secret user accounts. FortiGate: Enable password-policy with min-length >= 12 and complexity.",
        evaluator=_eval_password_controls,
    ),
    RuleDefinition(
        id="NET-004",
        name="Unnecessary & Insecure Services Disabled",
        category="Attack Surface",
        description="Verifies legacy or unencrypted services (HTTP management, small-servers, finger, source routing, PAD, global CDP) are disabled.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="HIGH",
        compliance_reference="CIS Cisco IOS 2.1.1-2.1.6 / NIST CM-7",
        evaluation_logic="Inspects service flags for HTTP server/admin, TCP/UDP small-servers, finger, IP source-route, PAD, and global CDP.",
        remediation_guidance="Disable unused services ('no ip http server', 'no service tcp-small-servers', 'no service udp-small-servers', 'no service finger', 'no ip source-route', 'no cdp run') and remove 'http' from FortiGate allowaccess.",
        evaluator=_eval_unnecessary_services,
    ),
    RuleDefinition(
        id="NET-005",
        name="Administrative Access Restricted",
        category="Access Control",
        description="Ensures remote management access is restricted to approved management subnets via VTY ACLs or FortiGate trusted hosts.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="HIGH",
        compliance_reference="CIS Cisco IOS 1.2.2 / CIS FortiGate 2.2.2 / NIST AC-3",
        evaluation_logic="Checks that all Cisco VTY lines apply an inbound 'access-class' and exec-timeout, or all FortiGate admins define 'trusthost' ranges.",
        remediation_guidance="Apply an inbound management ACL via 'access-class <ACL> in' and 'exec-timeout 10 0' on Cisco VTY lines. Configure 'set trusthost1 <subnet>' and short admintimeout on FortiGate admins.",
        evaluator=_eval_admin_access_restricted,
    ),
    RuleDefinition(
        id="NET-006",
        name="Access Control Policies & Traffic Logging",
        category="Access Control",
        description="Checks for presence of explicit ACLs with deny logging (Cisco) or firewall policies with traffic logging enabled (FortiGate).",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="MEDIUM",
        compliance_reference="NIST AC-4 / AU-2 / CIS Network Benchmarks",
        evaluation_logic="Validates ACL existence, permit-any risk, and explicit deny tail on Cisco IOS; validates 'logtraffic' on accept policies in FortiGate.",
        remediation_guidance="Define scoped ACLs ending with explicit 'deny ip any any log' (Cisco) and set 'logtraffic all' or 'utm' on FortiGate accept policies.",
        evaluator=_eval_access_control_policies,
    ),
    RuleDefinition(
        id="NET-007",
        name="Secure SNMP Configuration (v3 authPriv)",
        category="Monitoring",
        description="Flags insecure SNMPv1/v2c community strings and verifies SNMPv3 authPriv when SNMP is enabled.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="HIGH",
        compliance_reference="CIS Cisco IOS 2.2.1 / CIS FortiGate 2.3.1 / NIST SC-8",
        evaluation_logic="Checks for active SNMPv1/v2c communities (e.g., public/private) and verifies SNMPv3 authPriv configuration with host restrictions.",
        remediation_guidance="Remove SNMPv1/v2c community strings. Disable SNMP if unused, or configure SNMPv3 with SHA-256 auth and AES-256 priv restricted to monitoring servers.",
        evaluator=_eval_snmp_secure,
    ),
    RuleDefinition(
        id="NET-008",
        name="Centralized Logging & SIEM Forwarding",
        category="Logging & Audit",
        description="Ensures remote syslog/SIEM logging is configured for security monitoring and incident forensics.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="MEDIUM",
        compliance_reference="CIS Cisco IOS 2.3.1 / CIS FortiGate 3.1 / NIST AU-4, AU-6",
        evaluation_logic="Verifies remote syslog server targets and local buffer/memory logging directives; flags explicitly disabled logging as FAIL.",
        remediation_guidance="Configure at least one redundant syslog/SIEM server ('logging host <ip>' on Cisco IOS; 'config log syslogd setting' enable on FortiGate) with accurate timestamps.",
        evaluator=_eval_logging_enabled,
    ),
    RuleDefinition(
        id="NET-009",
        name="Unused or Insecure Interfaces Reviewed",
        category="Interface Hygiene",
        description="Identifies active interfaces labeled unused/staging/spare or active IP-enabled default VLAN1 interfaces.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="LOW",
        compliance_reference="NIST CM-7 / CIS Interface Hardening Guidance",
        evaluation_logic="Scans parsed interfaces with admin status 'up' for unused/spare/staging labels or Layer-3 IP assignment on default Vlan1.",
        remediation_guidance="Administratively shut down unused interfaces ('shutdown' on Cisco IOS; 'set status down' on FortiGate) and avoid assigning management IPs to default VLAN 1.",
        evaluator=_eval_unused_interfaces,
    ),
    RuleDefinition(
        id="NET-010",
        name="Firewall Policy Least Privilege",
        category="Firewall Security",
        description="Detects overly permissive firewall accept policies (e.g., src/dst/service set to 'all'/'ALL') and verifies explicit deny-all logging.",
        vendor_applicability=["fortinet_fortigate"],
        severity="CRITICAL",
        compliance_reference="CIS FortiGate 4.2 / NIST AC-6 / SC-7",
        evaluation_logic="Evaluates FortiGate accept policies for wildcard 'all' addresses and 'ALL' services; marks Cisco IOS as NOT_APPLICABLE.",
        remediation_guidance="Replace broad 'all'/'ALL' allow policies with least-privilege address objects, explicit service ports, UTM security profiles, and a trailing explicit deny-all logged rule.",
        evaluator=_eval_firewall_least_privilege,
    ),
    RuleDefinition(
        id="NET-011",
        name="AAA / Multi-Factor Authentication Controls",
        category="Authentication",
        description="Checks AAA new-model authentication on Cisco IOS and two-factor authentication (MFA) presence on FortiGate admin accounts.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="MEDIUM",
        compliance_reference="CIS Cisco IOS 1.1.1 / NIST IA-2(1), AC-2",
        evaluation_logic="Validates 'aaa new-model' + login method lists on Cisco IOS, and 'two-factor' attributes on FortiGate admins.",
        remediation_guidance="Enable 'aaa new-model' with TACACS+/RADIUS authentication on Cisco IOS, and enable FortiToken/SAML MFA for FortiGate administrators.",
        evaluator=_eval_aaa_controls,
    ),
    # Explicitly documented NOT-YET-IMPLEMENTED framework requirements (transparency)
    RuleDefinition(
        id="PLAN-001",
        name="NTP Cryptographic Authentication (Planned)",
        category="Time Sync",
        description="Framework requirement not yet implemented in this rule engine release: verify authenticated NTP peers for forensic log integrity.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="LOW",
        compliance_reference="CIS Cisco IOS 2.3.4 / NIST AU-8 (Not Yet Implemented)",
        evaluation_logic="Planned parser extension for 'ntp authenticate' and FortiOS 'config system ntp'.",
        remediation_guidance="Manually verify authenticated NTP synchronization with internal stratum servers.",
        implementation_status="planned",
    ),
    RuleDefinition(
        id="PLAN-002",
        name="Control Plane Policing & BGP MD5 Auth (Planned)",
        category="Routing Security",
        description="Framework requirement not yet implemented: verify CoPP policies and routing protocol peer authentication.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="MEDIUM",
        compliance_reference="CIS Cisco IOS 3.2 / NIST SC-5 (Not Yet Implemented)",
        evaluation_logic="Planned parser extension for routing protocol blocks and policy-map controls.",
        remediation_guidance="Manually review BGP/OSPF peer authentication and control plane rate-limiting policies.",
        implementation_status="planned",
    ),
    RuleDefinition(
        id="PLAN-003",
        name="TLS Cipher Suite & Certificate Expiry Checks (Planned)",
        category="Cryptography",
        description="Framework requirement not yet implemented: audit TLS 1.3 cipher lists and installed management certificates.",
        vendor_applicability=["cisco_ios", "fortinet_fortigate"],
        severity="MEDIUM",
        compliance_reference="NIST SC-13 / CIS FortiGate 2.1.5 (Not Yet Implemented)",
        evaluation_logic="Planned check for SSL/TLS protocol versions and certificate validity metadata.",
        remediation_guidance="Manually restrict management TLS to TLS 1.2+ with modern AEAD cipher suites.",
        implementation_status="planned",
    ),
]

RULE_MAP: dict[str, RuleDefinition] = {r.id: r for r in RULE_CATALOG}
