"""Cisco IOS configuration parser producing NormalizedConfig with source line references."""

import re
from pathlib import Path

import textfsm

from app.schemas.normalized_config import (
    NormalizedAAAConfig,
    NormalizedACLRule,
    NormalizedAdminAccess,
    NormalizedConfig,
    NormalizedInterface,
    NormalizedLoggingConfig,
    NormalizedPasswordControls,
    NormalizedSNMPConfig,
    NormalizedSSHConfig,
    NormalizedTelnetConfig,
    NormalizedUnusedServices,
    SourceLine,
)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _parse_interfaces_with_textfsm(content: str, line_map: dict[str, int]) -> list[NormalizedInterface]:
    """Use TextFSM template to extract structured Cisco interface records."""
    template_path = TEMPLATES_DIR / "cisco_ios_interfaces.textfsm"
    interfaces: list[NormalizedInterface] = []

    if template_path.exists():
        # TextFSM requires '!' delimiter between sections cleanly; keep raw IOS text
        with template_path.open("r", encoding="utf-8") as tpl_file:
            fsm = textfsm.TextFSM(tpl_file)
        # Ensure clean block termination if EOF lacks '!'
        rows = fsm.ParseText(content.rstrip() + "\n!\n")
        for row in rows:
            data = dict(zip(fsm.header, row))
            name = data.get("INTERFACE", "").strip()
            if not name:
                continue
            desc = (data.get("DESCRIPTION") or "").strip() or None
            ip_addr = (data.get("IP_ADDR") or "").strip() or None
            mask = (data.get("SUBNET_MASK") or "").strip() or None
            ag_in = (data.get("ACCESS_GROUP_IN") or "").strip() or None
            ag_out = (data.get("ACCESS_GROUP_OUT") or "").strip() or None
            if data.get("NO_SHUTDOWN"):
                status = "up"
            elif data.get("ADMIN_SHUTDOWN"):
                status = "down"
            else:
                status = "unknown"
            unused_hint = bool(desc and re.search(r"\b(unused|spare|staging|deprecated|old|temp)\b", desc, re.I))
            interfaces.append(
                NormalizedInterface(
                    name=name,
                    description=desc,
                    ip_address=ip_addr,
                    subnet_mask=mask,
                    admin_status=status,
                    access_group_in=ag_in,
                    access_group_out=ag_out,
                    is_unused_candidate=(status == "up" and unused_hint),
                    line_number=line_map.get(f"interface {name}"),
                )
            )
    return interfaces


def parse_cisco_ios(content: str) -> NormalizedConfig:
    """Parse Cisco IOS running/startup configuration into common NormalizedConfig JSON."""
    raw_lines = content.splitlines()
    line_map: dict[str, int] = {}
    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if stripped.startswith("interface "):
            line_map[stripped] = idx

    hostname: str | None = None
    os_version: str | None = None

    ssh = NormalizedSSHConfig()
    telnet = NormalizedTelnetConfig()
    aaa = NormalizedAAAConfig()
    pw = NormalizedPasswordControls()
    snmp = NormalizedSNMPConfig()
    logging_cfg = NormalizedLoggingConfig()
    unused = NormalizedUnusedServices()
    admin_access = NormalizedAdminAccess()
    acls: list[NormalizedACLRule] = []
    notes: list[str] = ["Parsed Cisco IOS configuration using TextFSM + line-indexed section parser."]

    current_vty: dict | None = None
    current_acl: NormalizedACLRule | None = None
    vty_has_ssh_flags: list[bool] = []
    vty_has_acl_flags: list[bool] = []
    vty_has_timeout_flags: list[bool] = []
    found_any_vty = False
    found_any_transport_input = False

    def _flush_vty() -> None:
        nonlocal current_vty
        if current_vty is not None:
            admin_access.vty_lines.append(current_vty)
            current_vty = None

    def _flush_acl() -> None:
        nonlocal current_acl
        if current_acl is not None:
            acls.append(current_acl)
            current_acl = None

    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!"):
            _flush_vty()
            _flush_acl()
            continue

        is_indented = raw.startswith((" ", "\t"))

        if not is_indented:
            _flush_vty()
            _flush_acl()

            # Hostname & version
            if m := re.match(r"^hostname\s+(\S+)", stripped):
                hostname = m.group(1)
            elif m := re.match(r"^version\s+(\S+)", stripped):
                os_version = m.group(1)

            # Password encryption & credentials
            elif stripped == "service password-encryption":
                pw.service_password_encryption = True
                pw.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no service password-encryption":
                pw.service_password_encryption = False
                pw.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif re.match(r"^enable\s+secret\b", stripped):
                pw.enable_secret_configured = True
                pw.evidence.append(SourceLine(line_number=idx, text="enable secret [REDACTED]"))
            elif re.match(r"^enable\s+password\b", stripped):
                pw.legacy_enable_password_present = True
                pw.weak_plaintext_passwords.append(SourceLine(line_number=idx, text="enable password [REDACTED]"))
                pw.evidence.append(SourceLine(line_number=idx, text="enable password [REDACTED]"))
            elif m := re.match(r"^username\s+(\S+)\s+.*?(password\s+[07]\s+\S+|password\s+\S+)", stripped):
                user_name = m.group(1)
                pw.weak_plaintext_passwords.append(SourceLine(line_number=idx, text=f"username {user_name} password [REDACTED]"))
                pw.evidence.append(SourceLine(line_number=idx, text=f"username {user_name} password [REDACTED]"))
                aaa.admin_accounts.append({"username": user_name, "secret_type": "legacy_password", "line_number": idx})
            elif m := re.match(r"^username\s+(\S+)\s+.*secret\b", stripped):
                user_name = m.group(1)
                aaa.admin_accounts.append({"username": user_name, "secret_type": "hashed_secret", "line_number": idx})

            # AAA
            elif stripped == "aaa new-model":
                aaa.new_model_enabled = True
                aaa.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no aaa new-model":
                aaa.new_model_enabled = False
                aaa.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped.startswith("aaa authentication login"):
                aaa.auth_configured = True
                aaa.evidence.append(SourceLine(line_number=idx, text=stripped))

            # SSH global settings
            elif m := re.match(r"^ip\s+ssh\s+version\s+(\d+)", stripped):
                ssh.enabled = True
                ssh.version = int(m.group(1))
                ssh.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif m := re.match(r"^ip\s+ssh\s+time-out\s+(\d+)", stripped):
                ssh.timeout_seconds = int(m.group(1))
                ssh.evidence.append(SourceLine(line_number=idx, text=stripped))

            # Unused / legacy services
            elif stripped == "ip http server":
                unused.http_server_enabled = True
                admin_access.http_admin_exposed = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no ip http server":
                unused.http_server_enabled = False
                admin_access.http_admin_exposed = False
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "ip http secure-server":
                unused.https_server_enabled = True
            elif stripped == "no ip http secure-server":
                unused.https_server_enabled = False
            elif stripped == "service tcp-small-servers":
                unused.tcp_small_servers = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no service tcp-small-servers":
                unused.tcp_small_servers = False
            elif stripped == "service udp-small-servers":
                unused.udp_small_servers = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no service udp-small-servers":
                unused.udp_small_servers = False
            elif stripped == "service finger":
                unused.finger_enabled = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no service finger":
                unused.finger_enabled = False
            elif stripped == "ip source-route":
                unused.source_route_enabled = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no ip source-route":
                unused.source_route_enabled = False
            elif stripped == "cdp run":
                unused.cdp_enabled = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped == "no cdp run":
                unused.cdp_enabled = False
            elif stripped == "no service pad":
                unused.pad_enabled = False
            elif stripped == "service pad":
                unused.pad_enabled = True
                unused.evidence.append(SourceLine(line_number=idx, text=stripped))

            # SNMP
            elif m := re.match(r"^snmp-server\s+community\s+(\S+)(?:\s+(RO|RW))?", stripped, re.I):
                comm = m.group(1)
                perm = (m.group(2) or "RO").upper()
                snmp.enabled = True
                snmp.v1_v2c_enabled = True
                redacted = f"snmp-server community {comm if comm.lower() in {'public', 'private'} else '[REDACTED]'} {perm}"
                snmp.insecure_communities.append(SourceLine(line_number=idx, text=redacted))
                snmp.evidence.append(SourceLine(line_number=idx, text=redacted))
            elif re.match(r"^snmp-server\s+(?:group|user)\s+.*\bv3\b", stripped, re.I):
                snmp.enabled = True
                if "priv" in stripped.lower():
                    snmp.v3_secure_enabled = True
                if "access " in stripped.lower():
                    snmp.access_restricted = True
                safe_line = re.sub(r"(auth\s+\S+\s+)\S+", r"\1[REDACTED]", stripped, flags=re.I)
                safe_line = re.sub(r"(priv\s+\S+\s+\d*\s*)\S+", r"\1[REDACTED]", safe_line, flags=re.I)
                snmp.evidence.append(SourceLine(line_number=idx, text=safe_line))

            # Logging
            elif m := re.match(r"^logging\s+(?:host\s+)?(\d{1,3}(?:\.\d{1,3}){3})", stripped):
                logging_cfg.enabled = True
                logging_cfg.syslog_configured = True
                logging_cfg.syslog_hosts.append(m.group(1))
                logging_cfg.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped.startswith("logging buffered"):
                logging_cfg.enabled = True
                logging_cfg.buffered_enabled = True
                logging_cfg.evidence.append(SourceLine(line_number=idx, text=stripped))
            elif stripped.startswith("service timestamps log"):
                logging_cfg.timestamps_enabled = True
                logging_cfg.evidence.append(SourceLine(line_number=idx, text=stripped))

            # Banner
            elif stripped.startswith("banner "):
                admin_access.banner_configured = True
                admin_access.evidence.append(SourceLine(line_number=idx, text=stripped[:80]))

            # Access-lists
            elif m := re.match(r"^ip\s+access-list\s+(standard|extended)\s+(\S+)", stripped):
                current_acl = NormalizedACLRule(name=m.group(2), acl_type=m.group(1), line_number=idx)
            elif m := re.match(r"^access-list\s+(\d+)\s+(.+)", stripped):
                acl_name = m.group(1)
                entry = m.group(2)
                acl = NormalizedACLRule(name=acl_name, acl_type="numbered", entries=[entry], line_number=idx)
                if re.search(r"\bpermit\s+(?:ip\s+)?any(?:\s+any)?\b", entry, re.I):
                    acl.overly_permissive = True
                if re.search(r"\bdeny\s+(?:ip\s+)?any(?:\s+any)?\b", entry, re.I):
                    acl.has_explicit_deny = True
                acls.append(acl)

            # VTY lines
            elif m := re.match(r"^line\s+(vty\s+[\d\s]+)$", stripped):
                found_any_vty = True
                current_vty = {
                    "name": m.group(1).strip(),
                    "line_number": idx,
                    "transport_input": None,
                    "access_class": None,
                    "exec_timeout": None,
                }
        else:
            # Indented subcommands
            if current_vty is not None:
                if m := re.match(r"^transport\s+input\s+(.+)", stripped):
                    found_any_transport_input = True
                    modes = m.group(1).strip().lower().split()
                    current_vty["transport_input"] = modes
                    if "telnet" in modes or "all" in modes:
                        telnet.enabled = True
                        telnet.exposure_points.append(f"line {current_vty['name']}")
                        telnet.evidence.append(SourceLine(line_number=idx, text=f"line {current_vty['name']}: {stripped}"))
                    if modes == ["ssh"]:
                        vty_has_ssh_flags.append(True)
                        if ssh.enabled is None:
                            ssh.enabled = True
                        ssh.evidence.append(SourceLine(line_number=idx, text=f"line {current_vty['name']}: {stripped}"))
                    else:
                        vty_has_ssh_flags.append(False)
                elif m := re.match(r"^access-class\s+(\S+)\s+in", stripped):
                    current_vty["access_class"] = m.group(1)
                    ssh.restricted_access_acl = m.group(1)
                    vty_has_acl_flags.append(True)
                    admin_access.evidence.append(SourceLine(line_number=idx, text=f"line {current_vty['name']}: {stripped}"))
                elif m := re.match(r"^exec-timeout\s+(\d+)\s*(\d*)", stripped):
                    mins = int(m.group(1))
                    secs = int(m.group(2)) if m.group(2) else 0
                    current_vty["exec_timeout"] = f"{mins} {secs}"
                    vty_has_timeout_flags.append((mins * 60 + secs) > 0)
            elif current_acl is not None:
                current_acl.entries.append(stripped)
                if re.search(r"\bdeny\s+(?:ip\s+)?any(?:\s+any)?\b", stripped, re.I):
                    current_acl.has_explicit_deny = True
                if re.search(r"\bpermit\s+ip\s+any\s+any\b|\bpermit\s+any\b", stripped, re.I):
                    current_acl.overly_permissive = True

    _flush_vty()
    _flush_acl()

    # Aggregate VTY findings safely (never turn UNKNOWN into PASS)
    if found_any_vty and found_any_transport_input:
        if telnet.enabled is None:
            telnet.enabled = False
        ssh.vty_ssh_only = bool(vty_has_ssh_flags) and all(vty_has_ssh_flags)
    if found_any_vty:
        admin_access.vty_access_class_applied = (
            len(vty_has_acl_flags) == len(admin_access.vty_lines) and len(vty_has_acl_flags) > 0
        )
        if vty_has_timeout_flags:
            admin_access.exec_timeout_configured = all(vty_has_timeout_flags)

    if snmp.enabled is None:
        snmp.enabled = False if re.search(r"(?m)^no\s+snmp-server\b", content) else None
    elif snmp.v1_v2c_enabled is None and snmp.v3_secure_enabled:
        snmp.v1_v2c_enabled = False

    if logging_cfg.enabled is None and re.search(r"(?m)^no\s+logging\s+on\b", content):
        logging_cfg.enabled = False

    interfaces = _parse_interfaces_with_textfsm(content, line_map)

    return NormalizedConfig(
        vendor="cisco_ios",
        os_version=os_version,
        hostname=hostname,
        line_count=len(raw_lines),
        interfaces=interfaces,
        ssh=ssh,
        telnet=telnet,
        aaa=aaa,
        password_controls=pw,
        acls=acls,
        firewall_policies=[],
        security_profiles=[],
        snmp=snmp,
        logging=logging_cfg,
        unused_services=unused,
        admin_access=admin_access,
        parser_notes=notes,
    )
