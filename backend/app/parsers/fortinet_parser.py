"""Fortinet FortiGate (FortiOS) configuration parser producing NormalizedConfig."""

import re

from app.schemas.normalized_config import (
    NormalizedAAAConfig,
    NormalizedAdminAccess,
    NormalizedConfig,
    NormalizedFirewallPolicy,
    NormalizedInterface,
    NormalizedLoggingConfig,
    NormalizedPasswordControls,
    NormalizedSNMPConfig,
    NormalizedSSHConfig,
    NormalizedTelnetConfig,
    NormalizedUnusedServices,
    SourceLine,
)

_SET_RE = re.compile(r'^set\s+([a-zA-Z0-9_-]+)\s*(.*)$')
_EDIT_RE = re.compile(r'^edit\s+"?([^"]+)"?$')
_QUOTED_TOKENS_RE = re.compile(r'"([^"]+)"|(\S+)')


def _tokenize_values(raw: str) -> list[str]:
    tokens = []
    for q, bare in _QUOTED_TOKENS_RE.findall(raw.strip()):
        tokens.append(q if q else bare)
    return tokens


def _parse_fortios_blocks(content: str) -> list[dict]:
    """Parse top-level FortiOS config blocks with line numbers for each edit entry."""
    blocks: list[dict] = []
    current_block: dict | None = None
    current_entry: dict | None = None
    depth = 0

    for line_no, raw in enumerate(content.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("config "):
            if depth == 0:
                current_block = {
                    "section": stripped[7:].strip(),
                    "line_number": line_no,
                    "settings": {},
                    "setting_lines": {},
                    "entries": [],
                }
                current_entry = None
            depth += 1
            continue

        if stripped == "end":
            if depth == 1 and current_block is not None:
                if current_entry is not None:
                    current_block["entries"].append(current_entry)
                    current_entry = None
                blocks.append(current_block)
                current_block = None
            depth = max(0, depth - 1)
            continue

        if depth != 1 or current_block is None:
            continue

        if m := _EDIT_RE.match(stripped):
            if current_entry is not None:
                current_block["entries"].append(current_entry)
            current_entry = {
                "id": m.group(1),
                "line_number": line_no,
                "settings": {},
                "setting_lines": {},
            }
        elif stripped == "next":
            if current_entry is not None:
                current_block["entries"].append(current_entry)
                current_entry = None
        elif m := _SET_RE.match(stripped):
            key = m.group(1).lower()
            val = m.group(2).strip()
            target = current_entry if current_entry is not None else current_block
            target["settings"][key] = val
            target["setting_lines"][key] = line_no

    if current_block is not None:
        if current_entry is not None:
            current_block["entries"].append(current_entry)
        blocks.append(current_block)

    return blocks


def parse_fortinet_fortigate(content: str) -> NormalizedConfig:
    """Parse Fortinet FortiGate configuration into common NormalizedConfig JSON."""
    raw_lines = content.splitlines()
    os_version: str | None = None
    for line in raw_lines[:5]:
        if line.startswith("#config-version="):
            os_version = line.split("=", 1)[1].split(":")[0].strip()
            break

    blocks = _parse_fortios_blocks(content)

    hostname: str | None = None
    interfaces: list[NormalizedInterface] = []
    ssh = NormalizedSSHConfig()
    telnet = NormalizedTelnetConfig()
    aaa = NormalizedAAAConfig()
    pw = NormalizedPasswordControls()
    policies: list[NormalizedFirewallPolicy] = []
    security_profiles: list[str] = []
    snmp = NormalizedSNMPConfig()
    logging_cfg = NormalizedLoggingConfig()
    unused = NormalizedUnusedServices()
    admin_access = NormalizedAdminAccess()
    notes: list[str] = ["Parsed Fortinet FortiGate (FortiOS) config blocks with source line tracking."]

    saw_interfaces = False
    any_http_allow = False
    any_ssh_allow = False
    any_telnet_allow = False
    any_admin_trusted_host = False
    all_admins_have_trusted_host = True
    saw_admin = False
    any_two_factor = False
    saw_snmp_v1_v2c = False
    saw_snmp_v3 = False

    for block in blocks:
        section = block["section"].lower()

        if section == "system global":
            settings = block["settings"]
            slines = block["setting_lines"]
            if "hostname" in settings:
                hostname = _tokenize_values(settings["hostname"])[0]
            if "admin-ssh-port" in settings:
                try:
                    ssh.port = int(settings["admin-ssh-port"])
                except ValueError:
                    pass
                ssh.evidence.append(SourceLine(line_number=slines["admin-ssh-port"], text=f"set admin-ssh-port {settings['admin-ssh-port']}"))
            if "strong-crypto" in settings:
                ssh.strong_crypto = settings["strong-crypto"].lower() == "enable"
                ssh.evidence.append(SourceLine(line_number=slines["strong-crypto"], text=f"set strong-crypto {settings['strong-crypto']}"))
            if "admintimeout" in settings:
                try:
                    mins = int(settings["admintimeout"])
                    admin_access.exec_timeout_configured = mins <= 15
                    admin_access.evidence.append(SourceLine(line_number=slines["admintimeout"], text=f"set admintimeout {mins}"))
                except ValueError:
                    pass

        elif section == "system admin":
            for entry in block["entries"]:
                saw_admin = True
                es = entry["settings"]
                admin_name = entry["id"]
                trusthosts = [v for k, v in es.items() if k.startswith("trusthost")]
                has_trusthost = bool(trusthosts)
                has_2fa = "two-factor" in es and es["two-factor"].lower() not in {"disable", ""}
                if has_trusthost:
                    any_admin_trusted_host = True
                else:
                    all_admins_have_trusted_host = False
                    aaa.unrestricted_admins.append(admin_name)
                if has_2fa:
                    any_two_factor = True
                aaa.admin_accounts.append(
                    {
                        "username": admin_name,
                        "accprofile": es.get("accprofile", "").strip('"'),
                        "trusted_host": has_trusthost,
                        "two_factor": has_2fa,
                        "line_number": entry["line_number"],
                    }
                )
                if not has_trusthost:
                    admin_access.evidence.append(
                        SourceLine(line_number=entry["line_number"], text=f'edit "{admin_name}" (no trusthost restriction)')
                    )

        elif section == "system interface":
            saw_interfaces = True
            for entry in block["entries"]:
                es = entry["settings"]
                sl = entry["setting_lines"]
                name = entry["id"]
                allow_tokens = [t.lower() for t in _tokenize_values(es.get("allowaccess", ""))]
                ip_parts = _tokenize_values(es.get("ip", ""))
                ip_addr = ip_parts[0] if len(ip_parts) >= 1 else None
                mask = ip_parts[1] if len(ip_parts) >= 2 else None
                raw_status = es.get("status", "up").lower()
                admin_status = "down" if raw_status == "down" else "up"
                alias = es.get("alias", "").strip('"') or None

                if "telnet" in allow_tokens:
                    any_telnet_allow = True
                    telnet.exposure_points.append(f"interface {name}")
                    telnet.evidence.append(SourceLine(line_number=sl.get("allowaccess", entry["line_number"]), text=f"{name}: allowaccess {' '.join(allow_tokens)}"))
                if "ssh" in allow_tokens:
                    any_ssh_allow = True
                    ssh.evidence.append(SourceLine(line_number=sl.get("allowaccess", entry["line_number"]), text=f"{name}: allowaccess {' '.join(allow_tokens)}"))
                if "http" in allow_tokens:
                    any_http_allow = True
                    unused.http_server_enabled = True
                    admin_access.http_admin_exposed = True
                    unused.evidence.append(SourceLine(line_number=sl.get("allowaccess", entry["line_number"]), text=f"{name}: allowaccess includes http"))

                unused_hint = bool(alias and re.search(r"\b(unused|spare|staging|deprecated|temp)\b", alias, re.I))
                interfaces.append(
                    NormalizedInterface(
                        name=name,
                        description=alias,
                        ip_address=ip_addr,
                        subnet_mask=mask,
                        admin_status=admin_status,
                        allowed_access=allow_tokens,
                        is_unused_candidate=(admin_status == "up" and unused_hint),
                        line_number=entry["line_number"],
                    )
                )

        elif section == "system password-policy":
            settings = block["settings"]
            slines = block["setting_lines"]
            status_val = settings.get("status", "").lower()
            if status_val == "enable":
                pw.password_policy_enabled = True
                pw.evidence.append(SourceLine(line_number=slines.get("status", block["line_number"]), text="password-policy status enable"))
            elif status_val == "disable":
                pw.password_policy_enabled = False
                pw.evidence.append(SourceLine(line_number=slines.get("status", block["line_number"]), text="password-policy status disable"))
            if "minimum-length" in settings:
                try:
                    pw.min_length = int(settings["minimum-length"])
                except ValueError:
                    pass
            complexity_keys = ("min-upper-case-letter", "min-lower-case-letter", "min-number", "min-non-alphanumeric")
            if any(k in settings for k in complexity_keys):
                pw.complexity_enforced = all(int(settings.get(k, "0") or 0) >= 1 for k in complexity_keys)

        elif section == "system snmp sysinfo":
            status_val = block["settings"].get("status", "").lower()
            if status_val in {"enable", "disable"}:
                snmp.enabled = status_val == "enable"
                snmp.evidence.append(SourceLine(line_number=block["setting_lines"].get("status", block["line_number"]), text=f"snmp sysinfo status {status_val}"))

        elif section == "system snmp community":
            for entry in block["entries"]:
                es = entry["settings"]
                if es.get("status", "enable").lower() != "disable":
                    saw_snmp_v1_v2c = True
                    comm = es.get("name", "").strip('"')
                    display = comm if comm.lower() in {"public", "private"} else "[REDACTED]"
                    snmp.insecure_communities.append(
                        SourceLine(line_number=entry["line_number"], text=f'snmp community "{display}" (v1/v2c enabled)')
                    )
                    snmp.evidence.append(
                        SourceLine(line_number=entry["line_number"], text=f'snmp community "{display}"')
                    )

        elif section == "system snmp user":
            for entry in block["entries"]:
                es = entry["settings"]
                sec_level = es.get("security-level", "").lower()
                if sec_level == "auth-priv":
                    saw_snmp_v3 = True
                if "notify-hosts" in es:
                    snmp.access_restricted = True
                snmp.evidence.append(
                    SourceLine(line_number=entry["line_number"], text=f'snmp user "{entry["id"]}" security-level {sec_level or "unspecified"}')
                )

        elif section in {"firewall av-profile", "ips sensor", "webfilter profile", "application list", "waf profile"}:
            for entry in block["entries"]:
                security_profiles.append(f"{section}:{entry['id']}")

        elif section == "firewall policy":
            for entry in block["entries"]:
                es = entry["settings"]
                action = es.get("action", "deny").lower()
                src_addr = _tokenize_values(es.get("srcaddr", ""))
                dst_addr = _tokenize_values(es.get("dstaddr", ""))
                services = _tokenize_values(es.get("service", ""))
                profiles = []
                for pk in ("av-profile", "ips-sensor", "webfilter-profile", "application-list"):
                    if pk in es:
                        profiles.append(f"{pk}={es[pk].strip('\"')}")
                src_all = any(s.lower() == "all" for s in src_addr)
                dst_all = any(d.lower() == "all" for d in dst_addr)
                svc_all = any(v.lower() == "all" for v in services)
                overly_permissive = (action == "accept") and ((src_all and dst_all) or (dst_all and svc_all))
                utm_raw = es.get("utm-status", "").lower()
                policies.append(
                    NormalizedFirewallPolicy(
                        policy_id=entry["id"],
                        name=es.get("name", "").strip('"') or None,
                        src_intf=es.get("srcintf", "").strip('"') or None,
                        dst_intf=es.get("dstintf", "").strip('"') or None,
                        src_addr=src_addr,
                        dst_addr=dst_addr,
                        services=services,
                        action=action,
                        log_traffic=es.get("logtraffic", "").lower() or None,
                        utm_enabled=(utm_raw == "enable") if utm_raw in {"enable", "disable"} else None,
                        security_profiles=profiles,
                        overly_permissive=overly_permissive,
                        line_number=entry["line_number"],
                    )
                )

        elif section == "log syslogd setting":
            settings = block["settings"]
            slines = block["setting_lines"]
            status_val = settings.get("status", "").lower()
            if status_val == "enable":
                logging_cfg.enabled = True
                logging_cfg.syslog_configured = True
                if "server" in settings:
                    logging_cfg.syslog_hosts.append(settings["server"].strip('"'))
                logging_cfg.evidence.append(SourceLine(line_number=slines.get("status", block["line_number"]), text=f"syslogd enable server={settings.get('server', 'unset')}"))
            elif status_val == "disable":
                logging_cfg.syslog_configured = False
                if logging_cfg.enabled is None:
                    logging_cfg.enabled = False
                logging_cfg.evidence.append(SourceLine(line_number=slines.get("status", block["line_number"]), text="syslogd status disable"))

        elif section == "log memory setting":
            status_val = block["settings"].get("status", "").lower()
            if status_val == "enable":
                logging_cfg.memory_logging_enabled = True
                if logging_cfg.enabled is None:
                    logging_cfg.enabled = True
                logging_cfg.evidence.append(SourceLine(line_number=block["setting_lines"].get("status", block["line_number"]), text="log memory status enable"))

    # Finalize normalized flags cleanly
    if saw_interfaces:
        telnet.enabled = any_telnet_allow
        ssh.enabled = any_ssh_allow
        if not any_http_allow:
            unused.http_server_enabled = False
            admin_access.http_admin_exposed = False
    if saw_admin:
        admin_access.trusted_hosts_enforced = all_admins_have_trusted_host and any_admin_trusted_host
        aaa.two_factor_enabled = any_two_factor
        aaa.auth_configured = True
    if saw_snmp_v1_v2c:
        snmp.v1_v2c_enabled = True
    elif snmp.enabled is True:
        snmp.v1_v2c_enabled = False
    if saw_snmp_v3:
        snmp.v3_secure_enabled = True

    return NormalizedConfig(
        vendor="fortinet_fortigate",
        os_version=os_version,
        hostname=hostname,
        line_count=len(raw_lines),
        interfaces=interfaces,
        ssh=ssh,
        telnet=telnet,
        aaa=aaa,
        password_controls=pw,
        acls=[],
        firewall_policies=policies,
        security_profiles=security_profiles,
        snmp=snmp,
        logging=logging_cfg,
        unused_services=unused,
        admin_access=admin_access,
        parser_notes=notes,
    )
