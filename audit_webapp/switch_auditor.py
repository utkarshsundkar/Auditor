"""Multi-vendor network switch configuration auditor.

Supports:
- FortiSwitchOS / FortiGate Switch-Controller (.conf)
- Cisco IOS / IOS-XE (Catalyst) & Cisco NX-OS (.cfg, .txt, .log)
- Arista EOS, HPE / Aruba, Juniper Junos Switch

Evaluates management plane, AAA, password policy, SNMP, L2 VLAN/trunk/DTP
hardening, STP BPDU/Root guard, DHCP snooping, DAI, port-security, storm
control, NTP, syslog, and interface hygiene.
"""

from __future__ import annotations

import gzip
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class SwitchFinding:
    """Represents a single switch configuration audit finding."""

    fid: str
    severity: str  # Critical, High, Medium, Low
    title: str
    locations: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    impact: str = ""
    remediation: list[str] = field(default_factory=list)


def _ext_label(filename: str) -> str:
    parts = filename.rsplit(".", 1)
    return parts[1].upper() if len(parts) == 2 else "CLI"


def _detect_switch_vendor(text: str, filename: str) -> str:
    low = text.lower()
    if (
        "config switch interface" in low
        or "config switch physical-port" in low
        or "config switch vlan" in low
        or "config switch stp" in low
        or "config switch-controller" in low
        or "config system switch-interface" in low
        or re.search(r"^#config-version=(?:FS|S\d+|FGT|FG)", text, re.IGNORECASE | re.MULTILINE)
    ):
        if "config switch-controller" in low or "config firewall policy" in low:
            return "FortiGate (Switch-Controller / FortiSwitch)"
        return "FortiSwitch (FortiSwitchOS)"
    if "nx-os" in low or "feature vpc" in low or "feature lacp" in low or "nxos" in low:
        return "Cisco NX-OS"
    if "arista" in low or "management api http-commands" in low:
        return "Arista EOS"
    if "aruba" in low or "procurve" in low or re.search(r"^\s*untagged\s+", text, re.MULTILINE):
        return "HPE / Aruba Switch"
    if re.search(r"^\s*set system host-name\b", text, re.MULTILINE) or "ethernet-switching" in low:
        return "Juniper Junos Switch"
    if "switchport" in low or "spanning-tree" in low or "line vty" in low or "service password-encryption" in low or re.search(r"^\s*vlan\s+\d+", text, re.MULTILINE):
        return "Cisco IOS / IOS-XE"
    return f"Network Switch ({_ext_label(filename)})"


def _find_line(lines: list[str], pattern: str) -> int | None:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, 1):
        if rx.search(line):
            return idx
    return None


# =============================================================================
# FORTISWITCH / FORTIOS PARSER & AUDITOR
# =============================================================================

def _parse_forti_blocks(lines: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Parse top-level FortiOS/FortiSwitchOS `config <path> ... end` blocks."""
    blocks: dict[str, list[dict[str, Any]]] = {}
    i = 0
    n = len(lines)

    while i < n:
        stripped = lines[i].strip()
        m_cfg = re.match(r"^config\s+(.+)$", stripped, re.IGNORECASE)
        if m_cfg and not lines[i].startswith((" ", "\t")):
            cfg_name = m_cfg.group(1).strip().lower()
            start_line = i + 1
            depth = 1
            j = i + 1
            raw_body: list[tuple[int, str]] = []
            while j < n and depth > 0:
                ls = lines[j].strip()
                if re.match(r"^config\s+", ls, re.IGNORECASE):
                    depth += 1
                elif ls.lower() == "end":
                    depth -= 1
                    if depth == 0:
                        break
                raw_body.append((j + 1, lines[j]))
                j += 1
            blocks.setdefault(cfg_name, []).append({
                "start": start_line,
                "end": j + 1,
                "raw": raw_body,
                "entries": _parse_forti_entries(raw_body),
                "sets": _parse_forti_top_sets(raw_body),
            })
            i = j + 1
            continue
        i += 1
    return blocks


def _parse_forti_top_sets(raw_body: list[tuple[int, str]]) -> dict[str, str]:
    """Extract `set key val` at depth 0 of a FortiOS config block."""
    sets: dict[str, str] = {}
    sub_depth = 0
    for _, line in raw_body:
        ls = line.strip()
        if re.match(r"^(?:config\s+|edit\s+)", ls, re.IGNORECASE):
            sub_depth += 1
            continue
        if ls.lower() in ("end", "next"):
            sub_depth = max(0, sub_depth - 1)
            continue
        if sub_depth == 0:
            m = re.match(r"^set\s+(\S+)\s+(.+)$", ls, re.IGNORECASE)
            if m:
                sets[m.group(1).lower()] = _clean_val(m.group(2))
    return sets


def _parse_forti_entries(raw_body: list[tuple[int, str]]) -> list[dict[str, Any]]:
    """Extract top-level `edit "<name>" ... next` entries inside a FortiOS config block."""
    entries: list[dict[str, Any]] = []
    idx = 0
    n = len(raw_body)
    sub_cfg_depth = 0
    while idx < n:
        ln, line = raw_body[idx]
        ls = line.strip()
        if re.match(r"^config\s+", ls, re.IGNORECASE):
            sub_cfg_depth += 1
            idx += 1
            continue
        if ls.lower() == "end":
            sub_cfg_depth = max(0, sub_cfg_depth - 1)
            idx += 1
            continue
        if sub_cfg_depth == 0:
            m_edit = re.match(r'^edit\s+"?([^"]+)"?$', ls, re.IGNORECASE)
            if m_edit:
                ename = m_edit.group(1).strip()
                start_l = ln
                sets: dict[str, str] = {}
                nested_blocks: dict[str, list[dict[str, Any]]] = {}
                k = idx + 1
                nested_depth = 0
                cur_sub_name = None
                cur_sub_raw: list[tuple[int, str]] = []
                while k < n:
                    kln, kline = raw_body[k]
                    kls = kline.strip()
                    if re.match(r"^config\s+(.+)$", kls, re.IGNORECASE):
                        if nested_depth == 0:
                            cur_sub_name = re.match(r"^config\s+(.+)$", kls, re.IGNORECASE).group(1).strip().lower()
                            cur_sub_raw = []
                        else:
                            cur_sub_raw.append((kln, kline))
                        nested_depth += 1
                    elif kls.lower() == "end" and nested_depth > 0:
                        nested_depth -= 1
                        if nested_depth == 0 and cur_sub_name:
                            nested_blocks.setdefault(cur_sub_name, []).append({
                                "entries": _parse_forti_entries(cur_sub_raw),
                                "sets": _parse_forti_top_sets(cur_sub_raw),
                            })
                            cur_sub_name = None
                        else:
                            cur_sub_raw.append((kln, kline))
                    elif nested_depth > 0:
                        cur_sub_raw.append((kln, kline))
                    elif kls.lower() == "next":
                        break
                    else:
                        ms = re.match(r"^set\s+(\S+)\s+(.+)$", kls, re.IGNORECASE)
                        if ms:
                            sets[ms.group(1).lower()] = ms.group(2).strip()
                    k += 1
                entries.append({
                    "name": ename,
                    "lines": (start_l, raw_body[min(k, n - 1)][0] if raw_body else start_l),
                    "sets": sets,
                    "nested": nested_blocks,
                })
                idx = k + 1
                continue
        idx += 1
    return entries


def _clean_val(v: str | None) -> str:
    if not v:
        return ""
    return v.strip().strip('"').strip("'")


def decrypt_fgbk_backup(raw_data: bytes, password: str = "") -> str:
    """Decrypt a Fortinet `#FGBK|<ver>|...` encrypted configuration backup."""
    if not raw_data.startswith(b"#FGBK|"):
        return raw_data.decode("utf-8", errors="replace")

    nl = raw_data.find(b"\n")
    if nl == -1:
        raise ValueError("Invalid #FGBK backup header (missing newline).")
    header = raw_data[:nl].decode("ascii", errors="replace")
    parts = header.split("|")
    fmt_ver = parts[1] if len(parts) > 1 else ""
    body = raw_data[nl + 1 :]

    if not password:
        raise ValueError(f"Encrypted Fortinet backup ({header}) requires a password.")

    pw_bytes = password.encode("utf-8")
    if fmt_ver == "3":
        if len(body) < 32 or len(body) % 16 != 0:
            raise ValueError("Corrupted #FGBK|3| payload length.")
        key = pw_bytes.ljust(16, b"\x00")[:16]
        iv = body[:16]
        pt = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(body[16:])
        pad = pt[-1]
        if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
            pt = pt[:-pad]
        marker = pt.find(b"#config-version=")
        if marker == -1:
            marker = pt.find(b"config ")
        if marker == -1:
            raise ValueError("Failed to decrypt #FGBK|3| config: invalid password or unsupported cipher.")
        return pt[marker:].decode("utf-8", errors="replace")

    if fmt_ver == "4":
        if len(body) < 28:
            raise ValueError("Corrupted #FGBK|4| payload length.")
        key = hashlib.sha256(pw_bytes).digest()
        iv = body[:12]
        tag = body[12:28]
        ct = body[28:]
        try:
            gz_bytes = AESGCM(key).decrypt(iv, ct + tag, None)
            return gzip.decompress(gz_bytes).decode("utf-8", errors="replace")
        except Exception as exc:
            raise ValueError(f"Failed to decrypt #FGBK|4| config: {exc}") from exc

    raise ValueError(f"Unsupported #FGBK backup format version: {fmt_ver or 'unknown'}")


def _finalize_cis_benchmark(benchmark_name: str, controls: list[dict[str, str]]) -> dict[str, Any]:
    """Compute summary counts and percentage compliance score for CIS benchmark controls."""
    passed = sum(1 for c in controls if c["status"] == "PASS")
    partial = sum(1 for c in controls if c["status"] == "PARTIAL")
    failed = sum(1 for c in controls if c["status"] == "FAIL")
    na = sum(1 for c in controls if c["status"] == "N/A")
    applicable = passed + partial + failed
    score_pct = round(100.0 * (passed + 0.5 * partial) / applicable) if applicable else 100
    return {
        "benchmark_name": benchmark_name,
        "score_pct": score_pct,
        "passed": passed,
        "partial": partial,
        "failed": failed,
        "not_applicable": na,
        "total": len(controls),
        "controls": controls,
    }


def _cis_ctrl(
    cid: str,
    section: str,
    level: str,
    title: str,
    status: str,
    expected: str,
    observed: str,
    remediation: str,
) -> dict[str, str]:
    return {
        "id": cid,
        "section": section,
        "level": level,
        "title": title,
        "status": status,
        "expected": expected,
        "observed": observed,
        "remediation": remediation,
    }


def _audit_fortiswitch(config_text: str, filename: str, vendor: str) -> dict[str, Any]:
    lines = config_text.splitlines()
    now = datetime.now(timezone.utc)
    blocks = _parse_forti_blocks(lines)

    # Version & Hostname
    m_ver = re.search(r"^#config-version=([^\r\n:]+)", config_text, re.IGNORECASE | re.MULTILINE)
    os_version = m_ver.group(1).strip() if m_ver else "FortiSwitchOS"

    sys_global = blocks.get("system global", [{}])[0].get("sets", {})
    hostname = sys_global.get("hostname") or sys_global.get("alias") or (filename.rsplit(".", 1)[0] or "FortiSwitch")
    admin_timeout = int(sys_global.get("admintimeout") or 5)
    admin_sport = sys_global.get("admin-sport") or "443"
    ssl_versions = sys_global.get("admin-https-ssl-versions") or "default"
    pre_banner = sys_global.get("pre-login-banner") or "disable"
    post_banner = sys_global.get("post-login-banner") or "disable"

    # System interfaces
    sys_intfs = blocks.get("system interface", [{}])[0].get("entries", [])
    # Switch interfaces (L2 ports)
    sw_intfs = blocks.get("switch interface", [{}])[0].get("entries", [])
    # Managed switches inside FortiGate switch-controller
    managed_switches = blocks.get("switch-controller managed-switch", [{}])[0].get("entries", [])
    # Physical ports
    phys_ports = {e["name"]: e["sets"] for e in blocks.get("switch physical-port", [{}])[0].get("entries", [])}
    # FortiGate virtual switch interfaces
    fg_sw_intfs = blocks.get("system switch-interface", [{}])[0].get("entries", [])

    # Admins & Password policy
    admins = blocks.get("system admin", [{}])[0].get("entries", [])
    pw_policy = blocks.get("system password-policy", [{}])[0].get("sets", {})

    # SNMP
    snmp_sys = blocks.get("system snmp sysinfo", [{}])[0].get("sets", {})
    snmp_comms = blocks.get("system snmp community", [{}])[0].get("entries", [])
    snmp_users = blocks.get("system snmp user", [{}])[0].get("entries", [])

    # NTP, DNS, Syslog
    ntp_sets = blocks.get("system ntp", [{}])[0].get("sets", {})
    ntp_entries = blocks.get("system ntp", [{}])[0].get("entries", [])
    # also nested config ntpserver inside system ntp
    ntp_raw = blocks.get("system ntp", [{}])[0].get("raw", [])
    ntp_servers = re.findall(r'set server\s+"?([^\s"]+)"?', "\n".join(l for _, l in ntp_raw), re.IGNORECASE)
    dns_sets = blocks.get("system dns", [{}])[0].get("sets", {})
    syslog_sets = blocks.get("log syslogd setting", [{}])[0].get("sets", {})
    syslog2_sets = blocks.get("log syslogd2 setting", [{}])[0].get("sets", {})
    syslog_filter = blocks.get("log syslogd filter", [{}])[0].get("sets", {})
    mirror_entries = blocks.get("switch mirror", [{}])[0].get("entries", [])

    # STP, Global L2, Storm-control, DHCP snooping
    stp_sets = blocks.get("switch stp settings", [{}])[0].get("sets", {})
    sw_global = blocks.get("switch global", [{}])[0].get("sets", {})
    storm_global = blocks.get("switch storm-control", [{}])[0].get("sets", {})
    lldp_sets = blocks.get("switch lldp settings", [{}])[0].get("sets", {})
    sw_vlans = blocks.get("switch vlan", [{}])[0].get("entries", [])

    # Normalize interfaces for unified reporting
    interfaces: list[dict[str, Any]] = []
    vlans: dict[str, str] = {}
    for v in sw_vlans:
        vlans[v["name"]] = _clean_val(v["sets"].get("description")) or f"VLAN_{v['name']}"

    # Collect switch ports from either `switch interface` or `switch-controller managed-switch -> config ports`
    parsed_sw_ports: list[dict[str, Any]] = list(sw_intfs)
    for msw in managed_switches:
        for pblock in msw.get("nested", {}).get("ports", []):
            for pe in pblock.get("entries", []):
                pe_copy = dict(pe)
                pe_copy["name"] = f"{msw['name']}:{pe['name']}"
                parsed_sw_ports.append(pe_copy)

    for si in sys_intfs:
        s = si["sets"]
        allowacc = _clean_val(s.get("allowaccess"))
        ip_v = _clean_val(s.get("ip"))
        interfaces.append({
            "name": f"sys:{si['name']}",
            "lines": si["lines"],
            "type": _clean_val(s.get("type")) or "system-intf",
            "shutdown": _clean_val(s.get("status")).lower() == "down",
            "description": _clean_val(s.get("description")) or _clean_val(s.get("alias")),
            "switchport_mode": "svi/mgmt",
            "access_vlan": _clean_val(s.get("vlanid")) or None,
            "native_vlan": None,
            "allowed_vlans": None,
            "ip_address": ip_v or None,
            "allowaccess": allowacc,
            "nonegotiate": True,
            "portfast": False,
            "bpduguard": False,
            "rootguard": False,
            "port_security": False,
            "dhcp_trust": False,
            "dai_trust": False,
            "ip_verify_source": False,
            "storm_control": False,
        })

    for swp in parsed_sw_ports:
        s = swp["sets"]
        pname = swp["name"]
        phys = phys_ports.get(pname, {})
        is_internal_cpu = pname.lower() == "internal"
        is_fortilink_isl = _clean_val(s.get("auto-discovery-fortilink")).lower() == "enable"
        is_shut = _clean_val(phys.get("status")).lower() == "down" or _clean_val(s.get("status")).lower() == "down"
        native_v = _clean_val(s.get("native-vlan")) or _clean_val(s.get("vlan")) or None
        allowed_v = _clean_val(s.get("allowed-vlans")) or None
        untagged_v = _clean_val(s.get("untagged-vlans")) or None
        is_trunk = bool(allowed_v and ("," in allowed_v or "-" in allowed_v or "all" in allowed_v.lower()))
        sw_mode = "internal-cpu" if is_internal_cpu else ("trunk" if is_trunk else "access")
        bpdu_g = _clean_val(s.get("stp-bpdu-guard")).lower() == "enabled"
        root_g = _clean_val(s.get("stp-root-guard")).lower() == "enabled"
        stp_state = _clean_val(s.get("stp-state")).lower()
        edge_port = _clean_val(s.get("edge-port")).lower() == "enabled"
        dhcp_snoop_mode = _clean_val(s.get("dhcp-snooping")).lower()
        dai_trust = _clean_val(s.get("arp-inspection-trust")).lower() == "trusted"
        psec_nested = swp.get("nested", {}).get("port-security", [])
        psec_mode = _clean_val(psec_nested[0]["sets"].get("port-security-mode")) if psec_nested else ""
        storm_nested = swp.get("nested", {}).get("storm-control", [])
        has_storm = bool(storm_nested and any(_clean_val(storm_nested[0]["sets"].get(k)).lower() == "enable" for k in ("broadcast", "unknown-unicast", "unknown-multicast")))
        desc = _clean_val(s.get("description")) or _clean_val(phys.get("description"))
        if not desc and is_fortilink_isl:
            desc = "FortiLink Auto-ISL"
        elif not desc and is_internal_cpu:
            desc = "Internal Switch CPU Port"

        interfaces.append({
            "name": pname,
            "lines": swp["lines"],
            "type": "internal-cpu" if is_internal_cpu else "l2",
            "shutdown": is_shut,
            "description": desc,
            "switchport_mode": sw_mode,
            "access_vlan": native_v if sw_mode == "access" else None,
            "native_vlan": native_v if sw_mode == "trunk" else None,
            "allowed_vlans": allowed_v,
            "untagged_vlans": untagged_v,
            "ip_address": None,
            "allowaccess": "",
            "stp_state": stp_state or "enabled",
            "edge_port": edge_port,
            "nonegotiate": True,
            "portfast": edge_port,
            "bpduguard": bpdu_g,
            "rootguard": root_g,
            "port_security": bool(psec_mode and psec_mode.lower() != "none"),
            "dhcp_trust": dhcp_snoop_mode == "trusted",
            "dai_trust": dai_trust,
            "ip_verify_source": _clean_val(s.get("ip-source-guard")).lower() == "enable",
            "storm_control": has_storm,
        })

    for fgsw in fg_sw_intfs:
        s = fgsw["sets"]
        interfaces.append({
            "name": f"vswitch:{fgsw['name']}",
            "lines": fgsw["lines"],
            "type": "virtual-switch",
            "shutdown": False,
            "description": f"Members: {_clean_val(s.get('member'))}",
            "switchport_mode": "virtual-switch",
            "access_vlan": None,
            "native_vlan": None,
            "allowed_vlans": None,
            "ip_address": None,
            "allowaccess": "",
            "nonegotiate": True,
            "portfast": False,
            "bpduguard": False,
            "rootguard": False,
            "port_security": False,
            "dhcp_trust": False,
            "dai_trust": False,
            "ip_verify_source": False,
            "storm_control": False,
        })

    # =========================================================================
    # FORTISWITCH AUDIT FINDINGS
    # =========================================================================
    findings: list[SwitchFinding] = []
    c_idx = h_idx = m_idx = l_idx = 0

    def add_finding(sev: str, title: str, locs: list[str], ev: list[str], impact: str, rems: list[str]) -> None:
        nonlocal c_idx, h_idx, m_idx, l_idx
        if sev == "Critical":
            c_idx += 1
            fid = f"C{c_idx}"
        elif sev == "High":
            h_idx += 1
            fid = f"H{h_idx}"
        elif sev == "Medium":
            m_idx += 1
            fid = f"M{m_idx}"
        else:
            l_idx += 1
            fid = f"L{l_idx}"
        findings.append(SwitchFinding(fid=fid, severity=sev, title=title, locations=locs, evidence=ev, impact=impact, remediation=rems))

    # 1. Management Plane Exposure (Cleartext HTTP/Telnet, Admin Trusthost, Timeout)
    mgmt_issues: list[str] = []
    cleartext_intfs = []
    for si in sys_intfs:
        aa = _clean_val(si["sets"].get("allowaccess")).lower().split()
        bad = [p for p in aa if p in ("http", "telnet")]
        if bad:
            cleartext_intfs.append(f"`{si['name']}` allows cleartext `{', '.join(bad)}` (lines {si['lines'][0]}–{si['lines'][1]}).")
    mgmt_issues.extend(cleartext_intfs)

    unrestricted_admins = []
    for ad in admins:
        s = ad["sets"]
        has_trust = any(k.startswith("trusthost") for k in s)
        if not has_trust:
            unrestricted_admins.append(f"`{ad['name']}` (profile `{_clean_val(s.get('accprofile')) or 'default'}`)")
    if unrestricted_admins:
        mgmt_issues.append(f"Admin account(s) have **no `trusthost` IP restriction**: {', '.join(unrestricted_admins)}.")

    if admin_timeout > 15 or admin_timeout == 0:
        mgmt_issues.append(f"Global `admintimeout` is **`{admin_timeout}` minutes** (recommended: 5–15 minutes).")
    if any(v in ssl_versions.lower() for v in ("tlsv1-0", "tlsv1-1", "sslv3")):
        mgmt_issues.append(f"`admin-https-ssl-versions` permits deprecated TLS/SSL: `{ssl_versions}`.")

    if mgmt_issues:
        add_finding(
            "Critical" if (cleartext_intfs or unrestricted_admins) else "High",
            "Management Plane Exposure (Cleartext HTTP/Telnet, Unrestricted Admins or Excessive Timeout)",
            [f"System Interface / Admin (line {_find_line(lines, r'^config system (?:interface|admin|global)') or 1})"],
            mgmt_issues,
            "Cleartext HTTP/Telnet exposes admin credentials on the wire; admin accounts without `trusthost` allow login attempts from any reachable subnet.",
            [
                "Remove `http` and `telnet` from `allowaccess` on all system/SVI interfaces; permit `https` and `ssh` only.",
                "Configure `set trusthost1..N` on every admin account restricting access to management jump hosts/NMS.",
                "Set `admintimeout` to `10` minutes and restrict `admin-https-ssl-versions` to `tlsv1-2 tlsv1-3`.",
            ],
        )

    # 2. Password Policy & External Auth (TACACS+/RADIUS)
    has_ext_auth = bool(blocks.get("user tacacs+") or blocks.get("user radius") or blocks.get("user ldap"))
    pw_status = _clean_val(pw_policy.get("status")).lower()
    if pw_status != "enable" or not has_ext_auth:
        ev = []
        if pw_status != "enable":
            ev.append("`config system password-policy` is disabled or not configured.")
        else:
            ev.append(f"Password policy active: min-length={pw_policy.get('minimum-length', 'default')}.")
        if not has_ext_auth:
            ev.append("No centralized TACACS+, RADIUS, or LDAP server configured (`config user tacacs+` / `radius`).")
        add_finding(
            "High" if pw_status != "enable" else "Medium",
            "Missing Password Complexity Policy and/or Centralized AAA (TACACS+/RADIUS)",
            [f"Password Policy / User Auth (line {_find_line(lines, r'^config system password-policy') or 1})"],
            ev,
            "Without an enforced password policy and centralized AAA, admins rely on static local passwords without complexity enforcement, central revocation, or MFA.",
            [
                "Enable `config system password-policy` (`set status enable`, `set minimum-length 12`, upper/lower/number/special requirements).",
                "Integrate switch administration with centralized TACACS+ or RADIUS with MFA.",
            ],
        )

    # 3. SNMPv1/v2c Exposure
    snmp_enabled = _clean_val(snmp_sys.get("status")).lower() == "enable"
    active_v2_comms = [c for c in snmp_comms if _clean_val(c["sets"].get("status")).lower() != "disable"]
    if snmp_enabled and active_v2_comms:
        ev = []
        for c in active_v2_comms[:8]:
            s = c["sets"]
            cname = _clean_val(s.get("name")) or c["name"]
            v1 = _clean_val(s.get("query-v1-status")) or "enable"
            v2 = _clean_val(s.get("query-v2c-status")) or "enable"
            hosts = c.get("nested", {}).get("hosts", [])
            hcount = len(hosts[0]["entries"]) if hosts else 0
            ev.append(f"SNMP community `{cname}` (v1={v1}, v2c={v2}, hosts_configured={hcount}).")
        if not snmp_users:
            ev.append("No SNMPv3 `authPriv` users configured (`config system snmp user`).")
        add_finding(
            "High",
            "Cleartext SNMPv1/v2c Communities Enabled",
            [f"SNMP Community (line {_find_line(lines, r'^config system snmp community') or 1})"],
            ev,
            "SNMPv1/v2c transmits community strings in plaintext, allowing passive sniffing or unauthorized device polling.",
            [
                "Disable or remove `config system snmp community` entries and migrate to SNMPv3 (`authPriv` SHA/AES) via `config system snmp user`.",
                "Restrict SNMP polling strictly to authorized NMS IP addresses.",
            ],
        )

    # 4. Layer 2 VLAN Hopping (Native VLAN 1, Unpruned Trunks)
    active_l2 = [i for i in interfaces if i["type"] == "l2" and not i["shutdown"]]
    vlan1_ports = [i["name"] for i in active_l2 if (i["access_vlan"] == "1" or i["native_vlan"] == "1" or (not i["access_vlan"] and not i["native_vlan"]))]
    unpruned_trunks = [i["name"] for i in active_l2 if i["switchport_mode"] == "trunk" and (not i["allowed_vlans"] or "all" in i["allowed_vlans"].lower() or "1-4094" in i["allowed_vlans"])]
    if vlan1_ports or unpruned_trunks:
        ev = []
        if vlan1_ports:
            ev.append(f"{len(vlan1_ports)} active switchport(s) use **default VLAN 1** as access or native VLAN: `{', '.join(vlan1_ports[:10])}`.")
        if unpruned_trunks:
            ev.append(f"{len(unpruned_trunks)} trunk port(s) allow all VLANs (`all`/`1-4094` or unpruned): `{', '.join(unpruned_trunks[:10])}`.")
        add_finding(
            "High",
            "Layer 2 VLAN Hopping Risks (Default VLAN 1 & Unpruned Trunks)",
            [f"Switch Interfaces (line {_find_line(lines, r'^config switch interface') or 1})"],
            ev,
            "Using default VLAN 1 on active/native ports and allowing all VLANs across trunks increases lateral blast radius and enables 802.1Q VLAN-hopping attacks.",
            [
                "Assign a dedicated unused native VLAN (e.g., VLAN 999) on trunk ports and move access ports off VLAN 1.",
                "Prune `allowed-vlans` on every trunk to only required VLAN IDs.",
            ],
        )

    # 5. STP Hardening (Disabled STP, Missing BPDU Guard / Root Guard)
    stp_issues: list[str] = []
    if _clean_val(stp_sets.get("status")).lower() == "disable":
        stp_issues.append("Global Spanning Tree (`config switch stp settings`) is **DISABLED**.")
    stp_off_ports = [i["name"] for i in active_l2 if i.get("stp_state") == "disabled"]
    if stp_off_ports:
        stp_issues.append(f"{len(stp_off_ports)} active port(s) disable STP (`set stp-state disabled`): `{', '.join(stp_off_ports[:8])}`.")
    edge_no_bpdu = [i["name"] for i in active_l2 if i["switchport_mode"] == "access" and not i["bpduguard"]]
    if edge_no_bpdu:
        stp_issues.append(f"{len(edge_no_bpdu)}/{len([x for x in active_l2 if x['switchport_mode']=='access'])} access port(s) lack `stp-bpdu-guard enabled`.")
    if active_l2 and not any(i["rootguard"] for i in active_l2):
        stp_issues.append("No ports have `stp-root-guard enabled` configured.")

    if stp_issues:
        add_finding(
            "Critical" if _clean_val(stp_sets.get("status")).lower() == "disable" else "High",
            "Spanning Tree Protocol (STP) Loop & Root-Hijack Risks",
            [f"STP Settings (line {_find_line(lines, r'^config switch stp') or 1})"],
            stp_issues,
            "Disabling STP or omitting BPDU Guard/Root Guard allows rogue switches or loops on edge ports to crash the L2 broadcast domain or hijack the STP root bridge.",
            [
                "Keep global STP enabled and never set `stp-state disabled` on user/edge ports.",
                "Enable `set stp-bpdu-guard enabled` on all edge/access ports and `set stp-root-guard enabled` on downstream links.",
            ],
        )

    # 6. First-Hop L2 Defenses (DHCP Snooping, DAI, Port Security, Storm Control)
    snoop_trusted: list[str] = []
    no_psec: list[str] = []
    global_storm_on = any(_clean_val(storm_global.get(k)).lower() == "enable" for k in ("broadcast", "unknown-unicast", "unknown-multicast"))
    no_storm: list[str] = []
    if active_l2:
        l2_def_gaps: list[str] = []
        snoop_trusted = [i["name"] for i in active_l2 if i["dhcp_trust"]]
        if not snoop_trusted:
            l2_def_gaps.append("No switchports configure `dhcp-snooping` (no trusted uplink / untrusted edge separation detected).")
        no_psec = [i["name"] for i in active_l2 if i["switchport_mode"] == "access" and not i["port_security"]]
        if no_psec:
            l2_def_gaps.append(f"{len(no_psec)} access port(s) lack `port-security` (802.1X / MAC auth / MAC limit).")
        no_storm = [i["name"] for i in active_l2 if not i["storm_control"]]
        if not global_storm_on and no_storm:
            l2_def_gaps.append(f"Global `config switch storm-control` is disabled and {len(no_storm)} port(s) lack per-port storm-control.")
        if l2_def_gaps:
            add_finding(
                "High",
                "Missing First-Hop L2 Defenses (DHCP Snooping, Port Security & Storm Control)",
                ["Switch Ports / Global L2"],
                l2_def_gaps,
                "Absence of DHCP snooping, port-security, and storm-control exposes the switching fabric to rogue DHCP spoofing, CAM exhaustion, and broadcast storms.",
                [
                    "Enable DHCP snooping (`untrusted` on access ports, `trusted` on uplinks) and Dynamic ARP Inspection on access VLANs.",
                    "Configure `port-security` (802.1X or static/sticky MAC limits) and enable `storm-control` thresholds.",
                ],
            )

    # 7. NTP, Syslog & DNS Posture
    ntp_sync = _clean_val(ntp_sets.get("ntpsync")).lower() == "enable"
    ntp_auth = _clean_val(ntp_sets.get("authentication")).lower() == "enable"
    syslog_on = _clean_val(syslog_sets.get("status")).lower() == "enable" or _clean_val(syslog2_sets.get("status")).lower() == "enable"
    syslog_srv = _clean_val(syslog_sets.get("server")) or _clean_val(syslog2_sets.get("server"))
    syslog_mode = _clean_val(syslog_sets.get("mode")).lower()
    syslog_enc = _clean_val(syslog_sets.get("enc-algorithm")).lower()
    syslog_sev = _clean_val(syslog_filter.get("severity")).lower()
    if not ntp_sync or not ntp_auth or not syslog_on or not syslog_srv or syslog_enc in ("", "disable") or syslog_sev in ("emergency", "alert", "critical"):
        ev = []
        if not ntp_sync:
            ev.append("NTP synchronization (`ntpsync`) is not enabled.")
        elif not ntp_auth:
            ev.append(f"NTP synchronization uses unauthenticated NTP (`set authentication disable`, servers: `{', '.join(ntp_servers) or 'default'}`).")
        if not syslog_on or not syslog_srv:
            ev.append("Remote Syslog forwarding (`config log syslogd setting`) is disabled or unconfigured.")
        else:
            if syslog_enc in ("", "disable"):
                ev.append(f"Syslog server `{syslog_srv}` sends logs unencrypted (`mode={syslog_mode or 'udp'}`, `enc-algorithm: {syslog_enc or 'disable'}`).")
            if syslog_sev in ("emergency", "alert", "critical"):
                ev.append(f"`config log syslogd filter` restricts forwarding to `severity {syslog_sev}`, dropping warning/notice/informational security and link events.")
        add_finding(
            "High" if (not ntp_sync and not syslog_on) else "Medium",
            "Time Synchronization (NTP) & Centralized Syslog Telemetry Gaps",
            [f"NTP / Syslog (line {_find_line(lines, r'^config (?:system ntp|log syslogd)') or 1})"],
            ev,
            "Without authenticated NTP sync and unthrottled encrypted remote syslog, security events, link flaps, and login audits lack reliable timestamps or complete off-box retention.",
            [
                "Enable authenticated internal NTP (`config system ntp` with `set ntpsync enable` and `set authentication enable`).",
                "Enable `config log syslogd setting` with reliable TLS transport (`set mode reliable`, `set enc-algorithm high`) and set `config log syslogd filter` `severity` to `information`.",
            ],
        )

    # 8. Login Banner, Public DNS, Default SNMP Cleanup & Unused Ports Hygiene
    hygiene_ev: list[str] = []
    if pre_banner != "enable" and post_banner != "enable":
        hygiene_ev.append("Neither `pre-login-banner` nor `post-login-banner` is enabled in `config system global`.")
    if _clean_val(sys_global.get("private-data-encryption")).lower() == "disable":
        hygiene_ev.append("`private-data-encryption` is `disable` in `config system global`.")
    if not snmp_enabled and active_v2_comms:
        names = [(_clean_val(c["sets"].get("name")) or c["name"]) for c in active_v2_comms[:4]]
        hygiene_ev.append(f"SNMP service is disabled, but default/residual v1/v2c community entry remains configured (`{', '.join(names)}`).")
    dns_pri = _clean_val(dns_sets.get("primary"))
    dns_sec = _clean_val(dns_sets.get("secondary"))
    if dns_pri in ("8.8.8.8", "4.2.2.2", "1.1.1.1") or dns_sec in ("8.8.8.8", "4.2.2.2", "1.1.1.1"):
        hygiene_ev.append(f"System DNS uses public resolvers (`{dns_pri}` / `{dns_sec}`).")
    no_desc = [i["name"] for i in active_l2 if not i["description"]]
    if no_desc:
        hygiene_ev.append(f"{len(no_desc)}/{len(active_l2)} active switchport(s) lack a `description`.")
    active_mirrors = [m["name"] for m in mirror_entries if _clean_val(m["sets"].get("status")).lower() == "active"]
    if active_mirrors:
        hygiene_ev.append(f"Active SPAN/port-mirror session(s) detected: `{', '.join(active_mirrors)}` (verify authorized IDS/monitoring scope).")
    if hygiene_ev:
        add_finding(
            "Low",
            "Switch Hygiene (Missing Login Banner, Residual SNMP/Encryption Settings or Port Descriptions)",
            ["Global / Physical Ports"],
            hygiene_ev,
            "Missing login banners weaken legal notice posture, residual default SNMP communities risk accidental exposure if SNMP is enabled, and undocumented ports slow incident response.",
            [
                "Enable `pre-login-banner` with authorized-use notice, enable `private-data-encryption`, remove unused `public` SNMP communities, and document/shut unused ports.",
            ],
        )

    sev_counts = {
        "Critical": sum(1 for f in findings if f.severity == "Critical"),
        "High": sum(1 for f in findings if f.severity == "High"),
        "Medium": sum(1 for f in findings if f.severity == "Medium"),
        "Low": sum(1 for f in findings if f.severity == "Low"),
    }
    active_intfs = [i for i in interfaces if not i["shutdown"]]
    l2_access = [i for i in active_l2 if i["switchport_mode"] == "access"]
    l2_trunks = [i for i in active_l2 if i["switchport_mode"] == "trunk"]
    svi_intfs = [i for i in interfaces if i["switchport_mode"] == "svi/mgmt"]

    # =========================================================================
    # CIS BENCHMARK COMPARISON (CIS Fortinet & Network Switch Baseline)
    # =========================================================================
    lockout_thresh = int(_clean_val(sys_global.get("admin-lockout-threshold")) or 0)
    ssh_v1_off = _clean_val(sys_global.get("admin-ssh-v1")).lower() == "disable"
    strong_crypto_on = _clean_val(sys_global.get("strong-crypto")).lower() == "enable"
    has_bad_tls = any(v in ssl_versions.lower() for v in ("tlsv1-0", "tlsv1-1", "sslv3"))
    timeout_ok = 1 <= admin_timeout <= 15
    pre_on = pre_banner.lower() not in ("", "disable")
    post_on = post_banner.lower() not in ("", "disable")
    pub_dns = dns_pri in ("8.8.8.8", "4.2.2.2", "1.1.1.1") or dns_sec in ("8.8.8.8", "4.2.2.2", "1.1.1.1")

    cis_controls = [
        _cis_ctrl(
            "CIS-1.1", "1. Network & DNS", "L1",
            "Ensure internal DNS servers are configured",
            "FAIL" if not (dns_pri or dns_sec) else ("PARTIAL" if pub_dns else "PASS"),
            "Primary & secondary internal DNS configured (`config system dns`)",
            f"Primary={dns_pri or 'None'}, Secondary={dns_sec or 'None'}" + (" (public DNS)" if pub_dns else ""),
            "Point `config system dns` to redundant internal DNS servers.",
        ),
        _cis_ctrl(
            "CIS-1.2", "1. Management Plane", "L1",
            "Disable cleartext HTTP & Telnet on management interfaces",
            "FAIL" if cleartext_intfs else "PASS",
            "`allowaccess` permits `https` / `ssh` only (no `http` or `telnet`)",
            f"{len(cleartext_intfs)} interface(s) allow HTTP/Telnet" if cleartext_intfs else "HTTP & Telnet disabled on all `system interface` entries",
            "Remove `http` and `telnet` from `allowaccess` on all system interfaces.",
        ),
        _cis_ctrl(
            "CIS-1.3", "1. Management Plane", "L1",
            "Restrict administrator logins using trusted hosts",
            "FAIL" if (not admins or unrestricted_admins) else "PASS",
            "All admin accounts define `set trusthost1..N`",
            f"{len(unrestricted_admins)}/{len(admins)} admin(s) lack `trusthost`" if admins else "No local admins parsed",
            "Configure `set trusthost1..N` on every `system admin` account.",
        ),
        _cis_ctrl(
            "CIS-2.1", "2. System Hardening", "L1",
            "Enable pre-login / post-login legal warning banners",
            "PASS" if (pre_on or post_on) else "FAIL",
            "`pre-login-banner` and/or `post-login-banner` enabled",
            f"pre-login={pre_banner or 'empty'}, post-login={post_banner or 'empty'}",
            "Enable `pre-login-banner` with an authorized-use notice.",
        ),
        _cis_ctrl(
            "CIS-2.2", "2. System Hardening", "L1",
            "Enforce admin idle timeout <= 15m and TLS 1.2/1.3 only",
            "PASS" if (timeout_ok and not has_bad_tls) else ("PARTIAL" if (timeout_ok or not has_bad_tls) else "FAIL"),
            "`admintimeout` 1–15 min and `admin-https-ssl-versions` >= TLS 1.2",
            f"`admintimeout`={admin_timeout}m, SSL versions=`{ssl_versions}`",
            "Set `admintimeout 10` and `set admin-https-ssl-versions tlsv1-2 tlsv1-3`.",
        ),
        _cis_ctrl(
            "CIS-2.3", "2. System Hardening", "L1",
            "Enable admin lockout threshold, strong-crypto & disable SSHv1",
            "PASS" if (lockout_thresh > 0 and ssh_v1_off and strong_crypto_on) else ("PARTIAL" if (lockout_thresh > 0 or ssh_v1_off) else "FAIL"),
            "`admin-lockout-threshold` > 0, `admin-ssh-v1 disable`, `strong-crypto enable`",
            f"lockout={lockout_thresh}, ssh-v1={'disable' if ssh_v1_off else 'not disabled'}, strong-crypto={'enable' if strong_crypto_on else 'unset'}",
            "Set `admin-lockout-threshold 3`, `admin-ssh-v1 disable`, `strong-crypto enable`.",
        ),
        _cis_ctrl(
            "CIS-2.4", "2. Auth & AAA", "L1",
            "Enable local password complexity policy",
            "PASS" if pw_status == "enable" else "FAIL",
            "`config system password-policy` enabled (`minimum-length >= 12`)",
            f"status={pw_status or 'not configured'}",
            "Enable `config system password-policy` with complexity and length >= 12.",
        ),
        _cis_ctrl(
            "CIS-2.5", "2. Auth & AAA", "L2",
            "Integrate centralized AAA (TACACS+ / RADIUS / LDAP)",
            "PASS" if has_ext_auth else "FAIL",
            "External TACACS+/RADIUS/LDAP server configured",
            "External AAA configured" if has_ext_auth else "Local authentication only (no TACACS+/RADIUS/LDAP)",
            "Configure `config user tacacs+` or `config user radius` with MFA.",
        ),
        _cis_ctrl(
            "CIS-3.1", "3. SNMP", "L1",
            "Disable SNMPv1/v2c communities and require SNMPv3 authPriv",
            "FAIL" if (snmp_enabled and active_v2_comms) else ("PARTIAL" if (not snmp_enabled and active_v2_comms) else "PASS"),
            "SNMP disabled or SNMPv3 `authPriv` only (no v1/v2c communities)",
            f"SNMP={'enabled' if snmp_enabled else 'disabled'}, v1/v2c communities={len(active_v2_comms)}, v3 users={len(snmp_users)}",
            "Remove all `config system snmp community` entries; use SNMPv3 `authPriv` if needed.",
        ),
        _cis_ctrl(
            "CIS-4.1", "4. Time & Logging", "L1",
            "Configure authenticated enterprise NTP synchronization",
            "PASS" if (ntp_sync and ntp_auth and ntp_servers) else ("PARTIAL" if ntp_sync else "FAIL"),
            "`ntpsync enable` and `authentication enable` with enterprise NTP servers",
            f"ntpsync={ntp_sync}, auth={ntp_auth}, servers={', '.join(ntp_servers) or 'None'}",
            "Enable `set authentication enable` in `config system ntp` with internal NTP servers.",
        ),
        _cis_ctrl(
            "CIS-4.2", "4. Time & Logging", "L1",
            "Forward encrypted unthrottled Syslog to SIEM",
            "PASS" if (syslog_on and syslog_srv and syslog_enc not in ("", "disable") and syslog_sev not in ("emergency", "alert", "critical")) else ("PARTIAL" if (syslog_on and syslog_srv) else "FAIL"),
            "Syslog enabled with TLS (`enc-algorithm`) and `severity information`",
            f"enabled={syslog_on}, server={syslog_srv or 'None'}, mode={syslog_mode or 'n/a'}, enc={syslog_enc or 'disable'}, filter={syslog_sev or 'default'}",
            "Set `mode reliable`, `enc-algorithm high`, and `config log syslogd filter` `severity information`.",
        ),
        _cis_ctrl(
            "CIS-5.1", "5. L2 Switch Security", "L1",
            "Eliminate default VLAN 1 access/native ports & prune trunks",
            "N/A" if not active_l2 else ("FAIL" if (vlan1_ports or unpruned_trunks) else "PASS"),
            "No active/native ports on VLAN 1; trunks prune `allowed-vlans`",
            f"VLAN-1 ports={len(vlan1_ports)}, unpruned trunks={len(unpruned_trunks)}",
            "Move active ports off VLAN 1, shut unused ports, and prune `allowed-vlans` on trunks.",
        ),
        _cis_ctrl(
            "CIS-5.2", "5. L2 Switch Security", "L1",
            "Enable STP with BPDU Guard on edge ports & Root Guard on uplinks",
            "N/A" if not active_l2 else (
                "FAIL" if (_clean_val(stp_sets.get("status")).lower() == "disable" or stp_off_ports)
                else ("PASS" if (not edge_no_bpdu and any(i["rootguard"] for i in active_l2)) else "PARTIAL")
            ),
            "Global STP enabled, `stp-bpdu-guard` on access ports, `stp-root-guard` on downstream trunks",
            f"STP={'disabled' if _clean_val(stp_sets.get('status')).lower() == 'disable' else 'enabled'}, missing BPDU Guard={len(edge_no_bpdu)}/{len(l2_access)}, Root Guard={'Yes' if any(i['rootguard'] for i in active_l2) else 'No'}",
            "Enable `stp-bpdu-guard enabled` on access ports and `stp-root-guard enabled` on trunks.",
        ),
        _cis_ctrl(
            "CIS-5.3", "5. L2 Switch Security", "L2",
            "Enable first-hop L2 defenses (DHCP Snooping, Port Security, Storm Control)",
            "N/A" if not active_l2 else (
                "PASS" if (snoop_trusted and not no_psec and (global_storm_on or not no_storm))
                else ("PARTIAL" if (snoop_trusted or len(no_psec) < len(l2_access) or global_storm_on or len(no_storm) < len(active_l2)) else "FAIL")
            ),
            "DHCP snooping trust separation, `port-security` on access ports, and storm-control active",
            f"DHCP trust ports={len(snoop_trusted)}, no port-sec={len(no_psec)}/{len(l2_access)}, storm-control={'global' if global_storm_on else f'{len(active_l2)-len(no_storm)}/{len(active_l2)} ports'}",
            "Configure `dhcp-snooping`, `port-security` (802.1X/MAC limit), and `storm-control`.",
        ),
    ]
    cis_benchmark = _finalize_cis_benchmark("CIS Fortinet Benchmark & L2 Switch Baseline (FortiSwitchOS)", cis_controls)

    return {
        "device_kind": "switch",
        "vendor": vendor,
        "filename": filename,
        "audit_date": now.strftime("%B %d, %Y"),
        "total_lines": len(lines),
        "hostname": hostname,
        "os_version": os_version,
        "system": {
            "aaa_new_model": has_ext_auth,
            "tacacs_radius": has_ext_auth,
            "svc_pw_enc": pw_status == "enable",
            "ssh_v2": True,
            "http_enabled": bool(cleartext_intfs),
            "https_enabled": True,
            "http_acl": not bool(unrestricted_admins),
            "snmp_communities": [(_clean_val(c["sets"].get("name")) or c["name"], "RO", "hosts") for c in active_v2_comms] if snmp_enabled else [],
            "snmp_v3_users": [u["name"] for u in snmp_users],
            "stp_mode": _clean_val(stp_sets.get("mode")) or ("Enabled" if _clean_val(stp_sets.get("status")).lower() != "disable" else "DISABLED"),
            "bpduguard_default": bool(active_l2 and not edge_no_bpdu),
            "dhcp_snooping": any(i["dhcp_trust"] for i in active_l2),
            "dai": any(i["dai_trust"] for i in active_l2),
            "ntp_servers": ntp_servers or (["Configured"] if ntp_sync else []),
            "ntp_auth": ntp_auth,
            "syslog_hosts": [syslog_srv] if (syslog_on and syslog_srv) else [],
            "timestamps": True,
            "banner": pre_banner == "enable" or post_banner == "enable",
            "cdp_disabled": True,
        },
        "counts": {
            "interfaces": len(interfaces),
            "active_interfaces": len(active_intfs),
            "access_ports": len(l2_access),
            "trunk_ports": len(l2_trunks),
            "svis": len(svi_intfs),
            "vlans": len(vlans),
            "vty_con_lines": len(admins),
        },
        "vlans": vlans,
        "interfaces": interfaces,
        "vty_con_lines": [
            {
                "name": f"admin:{a['name']}",
                "transport_input": f"HTTPS:{admin_sport} / SSH",
                "access_class": _clean_val(a["sets"].get("trusthost1")) or None,
                "login_mode": _clean_val(a["sets"].get("accprofile")) or "admin",
                "exec_timeout": (admin_timeout, 0),
                "no_login": False,
            }
            for a in admins
        ],
        "severity_counts": sev_counts,
        "cis_benchmark": cis_benchmark,
        "findings": [
            {
                "fid": f.fid,
                "severity": f.severity,
                "title": f.title,
                "locations": f.locations,
                "evidence": f.evidence,
                "impact": f.impact,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }


# =============================================================================
# CISCO / ARISTA / ARUBA / JUNIPER CLI PARSER & AUDITOR
# =============================================================================

def _parse_cisco_like_blocks(lines: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    """Parse Cisco IOS / NX-OS / Arista / Aruba style indented blocks: interfaces, lines, VLANs."""
    interfaces: list[dict[str, Any]] = []
    vty_con_lines: list[dict[str, Any]] = []
    vlans: dict[str, str] = {}

    n = len(lines)
    i = 0
    while i < n:
        raw = lines[i]
        stripped = raw.strip()

        m_vlan = re.match(r"^vlan\s+(\d+(?:[-,]\d+)*)$", stripped, re.IGNORECASE)
        if m_vlan and not raw.startswith((" ", "\t")):
            v_id = m_vlan.group(1)
            v_name = f"VLAN_{v_id}"
            j = i + 1
            while j < n and (lines[j].startswith((" ", "\t")) or lines[j].strip() == ""):
                m_vn = re.match(r"^\s*name\s+(.+)$", lines[j], re.IGNORECASE)
                if m_vn:
                    v_name = m_vn.group(1).strip().strip('"')
                j += 1
            if "," not in v_id and "-" not in v_id:
                vlans[v_id] = v_name
            i = j
            continue

        m_intf = re.match(r"^interface\s+(.+)$", stripped, re.IGNORECASE)
        if m_intf and not raw.startswith((" ", "\t")):
            iname = m_intf.group(1).strip()
            start_line = i + 1
            body: list[str] = []
            j = i + 1
            while j < n:
                nxt = lines[j]
                if nxt.strip() == "!":
                    break
                if nxt and not nxt.startswith((" ", "\t")):
                    break
                body.append(nxt.strip())
                j += 1
            end_line = j

            body_text = "\n".join(body)
            low_body = body_text.lower()
            is_shut = any(b.lower() == "shutdown" for b in body)
            desc = next((b[12:].strip() for b in body if b.lower().startswith("description ")), "")
            mode = "routed" if any(b.lower() == "no switchport" for b in body) else (
                "svi" if iname.lower().startswith("vlan") else (
                    "loopback" if iname.lower().startswith("loopback") else (
                        "port-channel" if iname.lower().startswith(("port-channel", "po")) else "l2"
                    )
                )
            )
            sw_mode = None
            m_swm = re.search(r"^switchport mode\s+(.+)$", body_text, re.IGNORECASE | re.MULTILINE)
            if m_swm:
                sw_mode = m_swm.group(1).strip().lower()
            elif any(b.lower().startswith("switchport access vlan") for b in body):
                sw_mode = "access"

            access_vlan = None
            m_av = re.search(r"^switchport access vlan\s+(\d+)", body_text, re.IGNORECASE | re.MULTILINE)
            if m_av:
                access_vlan = m_av.group(1)

            native_vlan = None
            m_nv = re.search(r"^switchport trunk native vlan\s+(\d+)", body_text, re.IGNORECASE | re.MULTILINE)
            if m_nv:
                native_vlan = m_nv.group(1)

            allowed_vlans = None
            m_alv = re.search(r"^switchport trunk allowed vlan\s+(.+)$", body_text, re.IGNORECASE | re.MULTILINE)
            if m_alv:
                allowed_vlans = m_alv.group(1).strip()

            ip_addr = None
            m_ip = re.search(r"^ip address\s+([^\s]+\s+[^\s]+|[^\s]+/\d+)", body_text, re.IGNORECASE | re.MULTILINE)
            if m_ip:
                ip_addr = m_ip.group(1).strip()

            interfaces.append({
                "name": iname,
                "lines": (start_line, end_line),
                "type": mode,
                "shutdown": is_shut,
                "description": desc,
                "switchport_mode": sw_mode,
                "access_vlan": access_vlan,
                "native_vlan": native_vlan,
                "allowed_vlans": allowed_vlans,
                "ip_address": ip_addr,
                "nonegotiate": "switchport nonegotiate" in low_body,
                "portfast": "spanning-tree portfast" in low_body or "spanning-tree port type edge" in low_body,
                "bpduguard": "bpduguard enable" in low_body or "bpduguard" in low_body,
                "rootguard": "guard root" in low_body,
                "port_security": "switchport port-security" in low_body,
                "dhcp_trust": "ip dhcp snooping trust" in low_body,
                "dai_trust": "ip arp inspection trust" in low_body,
                "ip_verify_source": "ip verify source" in low_body,
                "storm_control": "storm-control" in low_body,
                "no_cdp": "no cdp enable" in low_body,
                "no_lldp": "no lldp transmit" in low_body or "no lldp receive" in low_body,
                "proxy_arp_disabled": "no ip proxy-arp" in low_body,
                "redirects_disabled": "no ip redirects" in low_body,
                "body": body,
            })
            i = j
            continue

        m_line = re.match(r"^line\s+((?:con|vty|aux)\s+[\d\s]+.*)$", stripped, re.IGNORECASE)
        if m_line and not raw.startswith((" ", "\t")):
            lname = m_line.group(1).strip()
            start_line = i + 1
            body = []
            j = i + 1
            while j < n:
                nxt = lines[j]
                if nxt.strip() == "!":
                    break
                if nxt and not nxt.startswith((" ", "\t")):
                    break
                body.append(nxt.strip())
                j += 1
            body_text = "\n".join(body)
            m_tr = re.search(r"^transport input\s+(.+)$", body_text, re.IGNORECASE | re.MULTILINE)
            m_ac = re.search(r"^access-class\s+([^\s]+)", body_text, re.IGNORECASE | re.MULTILINE)
            m_et = re.search(r"^exec-timeout\s+(\d+)\s+(\d+)", body_text, re.IGNORECASE | re.MULTILINE)
            m_lg = re.search(r"^login(?:\s+(.+))?$", body_text, re.IGNORECASE | re.MULTILINE)
            vty_con_lines.append({
                "name": f"line {lname}",
                "lines": (start_line, j),
                "transport_input": m_tr.group(1).strip().lower() if m_tr else None,
                "access_class": m_ac.group(1).strip() if m_ac else None,
                "exec_timeout": (int(m_et.group(1)), int(m_et.group(2))) if m_et else None,
                "login_mode": (m_lg.group(1).strip() if (m_lg and m_lg.group(1)) else ("login" if m_lg else None)),
                "no_login": any(b.lower() == "no login" for b in body),
            })
            i = j
            continue

        i += 1

    return interfaces, vty_con_lines, vlans


def audit_switch_config(config_text: str | bytes, filename: str = "switch.cfg", password: str = "") -> dict[str, Any]:
    """Audit a network switch configuration (FortiSwitch, Cisco, Arista, Aruba, Juniper)."""
    if isinstance(config_text, (bytes, bytearray)):
        config_text = decrypt_fgbk_backup(bytes(config_text), password=password)
    elif config_text.startswith("#FGBK|"):
        config_text = decrypt_fgbk_backup(config_text.encode("latin-1", errors="ignore"), password=password)
    vendor = _detect_switch_vendor(config_text, filename)
    if "FortiSwitch" in vendor or "FortiGate" in vendor:
        return _audit_fortiswitch(config_text, filename, vendor)

    lines = config_text.splitlines()
    now = datetime.now(timezone.utc)

    m_host = re.search(r"^\s*(?:hostname|set system host-name|sysname)[ \t]+[\"']?([^\s\"']+)", config_text, re.IGNORECASE | re.MULTILINE)
    hostname = m_host.group(1) if m_host else (filename.rsplit(".", 1)[0] or "Switch")
    m_ver = re.search(r"^\s*(?:version|!Version|Software Version|Image)[ \t]+([^\r\n]+)", config_text, re.IGNORECASE | re.MULTILINE)
    os_version = m_ver.group(1).strip() if m_ver else "Detected CLI"

    interfaces, vty_con_lines, vlans = _parse_cisco_like_blocks(lines)

    low = config_text.lower()
    has_aaa_new_model = bool(re.search(r"^\s*aaa new-model\b", config_text, re.IGNORECASE | re.MULTILINE))
    has_tacacs_radius = bool(re.search(r"^\s*(?:tacacs(?:-server|\s+server)|radius(?:-server|\s+server)|aaa group server)", config_text, re.IGNORECASE | re.MULTILINE))
    has_svc_pw_enc = bool(re.search(r"^\s*service password-encryption\b", config_text, re.IGNORECASE | re.MULTILINE))
    has_ssh_v2 = bool(re.search(r"^\s*ip ssh version[ \t]+2\b", config_text, re.IGNORECASE | re.MULTILINE))

    weak_creds: list[str] = []
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if re.match(r"^enable password\s+", s, re.IGNORECASE):
            weak_creds.append(f"Line {idx}: `enable password ...` uses weak `enable password` instead of `enable secret`.")
        m_user = re.match(r"^username\s+(\S+)\s+.*\bpassword\s+(0|7)?\s*\S+", s, re.IGNORECASE)
        if m_user:
            ptype = m_user.group(2) or "0/plaintext"
            weak_creds.append(f"Line {idx}: local user `{m_user.group(1)}` uses reversible `password {ptype}` instead of `secret`.")

    http_enabled = bool(re.search(r"^\s*ip http server\b", config_text, re.IGNORECASE | re.MULTILINE)) and not bool(
        re.search(r"^\s*no ip http server\b", config_text, re.IGNORECASE | re.MULTILINE)
    )
    https_enabled = bool(re.search(r"^\s*ip http secure-server\b", config_text, re.IGNORECASE | re.MULTILINE))
    http_acl = bool(re.search(r"^\s*ip http access-class\b", config_text, re.IGNORECASE | re.MULTILINE))

    # Fix single-line horizontal whitespace [ \t]* so it never matches across newlines!
    snmp_communities = re.findall(r"^[ \t]*snmp-server community[ \t]+(\S+)(?:[ \t]+(RO|RW))?(?:[ \t]+(\S+))?", config_text, re.IGNORECASE | re.MULTILINE)
    snmp_v3_users = re.findall(r"^[ \t]*snmp-server user[ \t]+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)

    m_stp_mode = re.search(r"^\s*spanning-tree mode[ \t]+([^\r\n]+)", config_text, re.IGNORECASE | re.MULTILINE)
    stp_mode = m_stp_mode.group(1).strip() if m_stp_mode else "Default / Unconfigured"
    has_bpduguard_def = bool(re.search(r"^\s*spanning-tree portfast (?:edge )?bpduguard default\b", config_text, re.IGNORECASE | re.MULTILINE))
    has_vlan_dot1q_tag_native = bool(re.search(r"^\s*vlan dot1q tag native\b", config_text, re.IGNORECASE | re.MULTILINE))

    has_dhcp_snoop = bool(re.search(r"^\s*ip dhcp snooping\b", config_text, re.IGNORECASE | re.MULTILINE))
    m_dhcp_vlans = re.search(r"^\s*ip dhcp snooping vlan[ \t]+([^\r\n]+)", config_text, re.IGNORECASE | re.MULTILINE)
    has_dai = bool(re.search(r"^\s*ip arp inspection vlan\b", config_text, re.IGNORECASE | re.MULTILINE))

    ntp_servers = re.findall(r"^[ \t]*ntp server[ \t]+([^\s\r\n]+)", config_text, re.IGNORECASE | re.MULTILINE)
    ntp_auth = bool(re.search(r"^\s*ntp authenticate\b", config_text, re.IGNORECASE | re.MULTILINE))
    syslog_hosts = re.findall(r"^[ \t]*logging (?:host[ \t]+)?(\d+\.\d+\.\d+\.\d+|\S+)", config_text, re.IGNORECASE | re.MULTILINE)
    syslog_hosts = [h for h in syslog_hosts if h.lower() not in ("buffered", "console", "monitor", "trap", "on", "facility", "source-interface", "origin-id")]
    has_timestamps = bool(re.search(r"^\s*service timestamps log datetime", config_text, re.IGNORECASE | re.MULTILINE))
    has_banner = bool(re.search(r"^\s*banner[ \t]+(?:motd|login|exec)\b", config_text, re.IGNORECASE | re.MULTILINE))
    cdp_disabled = bool(re.search(r"^\s*no cdp run\b", config_text, re.IGNORECASE | re.MULTILINE))
    lldp_enabled = bool(re.search(r"^\s*lldp run\b", config_text, re.IGNORECASE | re.MULTILINE))
    small_servers = bool(re.search(r"^\s*service (?:tcp|udp)-small-servers\b", config_text, re.IGNORECASE | re.MULTILINE)) and not bool(
        re.search(r"^\s*no service (?:tcp|udp)-small-servers\b", config_text, re.IGNORECASE | re.MULTILINE)
    )
    source_route_enabled = not bool(re.search(r"^\s*no ip source-route\b", config_text, re.IGNORECASE | re.MULTILINE))
    bootp_enabled = not bool(re.search(r"^\s*no ip bootp server\b", config_text, re.IGNORECASE | re.MULTILINE))

    active_intfs = [i for i in interfaces if not i["shutdown"]]
    l2_access = [i for i in active_intfs if i["switchport_mode"] == "access"]
    l2_trunks = [i for i in active_intfs if i["switchport_mode"] == "trunk"]
    svi_intfs = [i for i in active_intfs if i["type"] == "svi"]
    unused_no_shut = [
        i for i in active_intfs
        if i["type"] == "l2" and not i["description"] and not i["ip_address"] and not i["switchport_mode"]
    ]

    findings: list[SwitchFinding] = []
    c_idx = h_idx = m_idx = l_idx = 0

    def add_finding(sev: str, title: str, locs: list[str], ev: list[str], impact: str, rems: list[str]) -> None:
        nonlocal c_idx, h_idx, m_idx, l_idx
        if sev == "Critical":
            c_idx += 1
            fid = f"C{c_idx}"
        elif sev == "High":
            h_idx += 1
            fid = f"H{h_idx}"
        elif sev == "Medium":
            m_idx += 1
            fid = f"M{m_idx}"
        else:
            l_idx += 1
            fid = f"L{l_idx}"
        findings.append(SwitchFinding(fid=fid, severity=sev, title=title, locations=locs, evidence=ev, impact=impact, remediation=rems))

    vty_issues: list[str] = []
    for ln in vty_con_lines:
        is_vty = "vty" in ln["name"].lower()
        if ln["no_login"] or not ln["login_mode"]:
            vty_issues.append(f"`{ln['name']}` (lines {ln['lines'][0]}–{ln['lines'][1]}) has `no login` or no authentication method configured.")
        if is_vty:
            tr = ln["transport_input"]
            if tr is None or "telnet" in tr or "all" in tr:
                vty_issues.append(f"`{ln['name']}` permits cleartext **Telnet** (`transport input {tr or 'default/all'}`).")
            if not ln["access_class"]:
                vty_issues.append(f"`{ln['name']}` has **no `access-class` ACL** restricting management source IPs.")
        if not ln["exec_timeout"] or ln["exec_timeout"] == (0, 0):
            vty_issues.append(f"`{ln['name']}` has infinite or default `exec-timeout`.")

    if http_enabled:
        vty_issues.append("Unencrypted `ip http server` is enabled (`no ip http server` missing).")
    if https_enabled and not http_acl:
        vty_issues.append("`ip http secure-server` is enabled without `ip http access-class` source IP filtering.")
    if not has_ssh_v2 and "ios" in vendor.lower():
        vty_issues.append("SSHv1 fallback is not disabled (`ip ssh version 2` missing).")

    if vty_issues:
        is_crit = any("Telnet" in x or "no login" in x or "ip http server" in x for x in vty_issues)
        add_finding(
            "Critical" if is_crit else "High",
            "Management Plane Exposure (Cleartext Telnet / HTTP / Unfiltered VTY)",
            [f"Line & HTTP Config (line {_find_line(lines, r'^line vty') or 1})"],
            vty_issues,
            "Cleartext Telnet/HTTP exposes administrator credentials in transit, while missing VTY `access-class` ACLs and unauthenticated lines allow network-wide brute-force or unauthorized CLI takeover.",
            [
                "Enforce `transport input ssh` on all `line vty` blocks and set `ip ssh version 2`.",
                "Bind an explicit management `access-class <ACL> in` on VTY lines and configure `exec-timeout 10 0`.",
                "Disable `no ip http server` (and restrict `ip http secure-server` with `ip http access-class`).",
            ],
        )

    if weak_creds or (not has_aaa_new_model and "ios" in vendor.lower()) or not has_tacacs_radius or not has_svc_pw_enc:
        ev = list(weak_creds[:8])
        if not has_svc_pw_enc and "ios" in vendor.lower():
            ev.append("`service password-encryption` is not enabled.")
        if not has_aaa_new_model and "ios" in vendor.lower():
            ev.append("`aaa new-model` is disabled (`no aaa new-model` or absent).")
        if not has_tacacs_radius:
            ev.append("No centralized TACACS+ or RADIUS authentication server configured.")
        add_finding(
            "Critical" if weak_creds else "High",
            "Weak Credential Storage (Plaintext/Type-7 Passwords) & Missing Centralized AAA",
            [f"Users / AAA (line {_find_line(lines, r'enable|username|aaa') or 1})"],
            ev,
            "Cisco Type-7 and plaintext passwords are trivially reversible; lack of `aaa new-model` and TACACS+/RADIUS prevents individual accountability, centralized revocation, and MFA enforcement.",
            [
                "Replace all `enable password` and `username ... password` entries with `secret` (Type 8/9 PBKDF2/scrypt) and enable `service password-encryption`.",
                "Enable `aaa new-model` with TACACS+/RADIUS (`aaa authentication login default group ... local`) and command accounting.",
            ],
        )

    if snmp_communities:
        rw_comms = [c for c in snmp_communities if (c[1] or "").upper() == "RW"]
        ev = [f"SNMPv1/v2c community `{c[0]}` ({c[1] or 'RO'}) ACL={c[2] or 'NONE'}" for c in snmp_communities[:8]]
        if not snmp_v3_users:
            ev.append("No SNMPv3 `authPriv` users configured.")
        add_finding(
            "Critical" if rw_comms else "High",
            "Cleartext SNMPv1/v2c Communities Configured" + (" (Read-Write Exposed!)" if rw_comms else ""),
            [f"SNMP Config (line {_find_line(lines, r'^snmp-server') or 1})"],
            ev,
            "SNMPv1/v2c transmits community strings in cleartext; Read-Write (`RW`) communities allow remote attackers to modify switch configs, VLANs, and routing.",
            [
                "Remove all `snmp-server community` (v1/v2c) strings—especially `RW` communities.",
                "Migrate to SNMPv3 (`priv` AES-128 + `auth` SHA) restricted by an NMS ACL.",
            ],
        )

    l2_issues: list[str] = []
    vlan1_access = [i["name"] for i in l2_access if i["access_vlan"] in (None, "1")]
    vlan1_native_trunks = [i["name"] for i in l2_trunks if i["native_vlan"] in (None, "1")]
    unrestricted_trunks = [i["name"] for i in l2_trunks if not i["allowed_vlans"] or "all" in i["allowed_vlans"].lower()]
    dtp_unsecured = [i["name"] for i in (l2_access + l2_trunks) if not i["nonegotiate"]]
    if vlan1_access:
        l2_issues.append(f"{len(vlan1_access)} active access port(s) remain on default **VLAN 1**: `{', '.join(vlan1_access[:8])}`.")
    if vlan1_native_trunks:
        l2_issues.append(f"{len(vlan1_native_trunks)} trunk port(s) use **native VLAN 1**: `{', '.join(vlan1_native_trunks[:8])}`.")
    if unrestricted_trunks:
        l2_issues.append(f"{len(unrestricted_trunks)} trunk port(s) lack `switchport trunk allowed vlan` pruning: `{', '.join(unrestricted_trunks[:8])}`.")
    if dtp_unsecured and (l2_access or l2_trunks):
        l2_issues.append(f"{len(dtp_unsecured)} switchport(s) do not disable DTP (`switchport nonegotiate` missing).")
    if l2_trunks and not has_vlan_dot1q_tag_native:
        l2_issues.append("Global `vlan dot1q tag native` is not enabled.")

    if l2_issues:
        add_finding(
            "High",
            "Layer 2 VLAN Hopping Risks (Default VLAN 1, Unpruned Trunks & Active DTP)",
            ["Switchports / Trunks"],
            l2_issues,
            "Default native VLAN 1, unpruned trunks, and active DTP allow attackers on edge ports to negotiate rogue trunks or perform double-tagged 802.1Q VLAN-hopping attacks.",
            [
                "Move all access ports off VLAN 1 to dedicated user/data VLANs and park unused ports in an isolated blackhole VLAN.",
                "Configure a dedicated unused native VLAN (e.g., 999) on all trunks, enable `vlan dot1q tag native`, prune `allowed vlan` lists, and add `switchport nonegotiate`.",
            ],
        )

    if l2_access or l2_trunks:
        fhrp_l2_gaps: list[str] = []
        if not has_dhcp_snoop or not m_dhcp_vlans:
            fhrp_l2_gaps.append("`ip dhcp snooping` (or `ip dhcp snooping vlan <list>`) is not enabled.")
        if not has_dai:
            fhrp_l2_gaps.append("Dynamic ARP Inspection (`ip arp inspection vlan <list>`) is not configured.")
        no_psec = [i["name"] for i in l2_access if not i["port_security"]]
        if no_psec:
            fhrp_l2_gaps.append(f"{len(no_psec)}/{len(l2_access)} access port(s) lack `switchport port-security` MAC limiting.")
        no_ipsg = [i["name"] for i in l2_access if not i["ip_verify_source"]]
        if no_ipsg:
            fhrp_l2_gaps.append(f"{len(no_ipsg)}/{len(l2_access)} access port(s) lack IP Source Guard (`ip verify source`).")
        no_storm = [i["name"] for i in (l2_access + l2_trunks) if not i["storm_control"]]
        if no_storm:
            fhrp_l2_gaps.append(f"{len(no_storm)} active L2 port(s) lack `storm-control` broadcast/multicast thresholds.")
        if fhrp_l2_gaps:
            add_finding(
                "High",
                "Missing First-Hop L2 Defenses (DHCP Snooping, DAI, Port Security & Storm Control)",
                ["Global L2 / Access Interfaces"],
                fhrp_l2_gaps,
                "Without DHCP Snooping, Dynamic ARP Inspection, and Port Security, malicious endpoints can launch rogue DHCP servers, ARP cache poisoning (MITM), CAM table flooding, or broadcast storms.",
                [
                    "Enable `ip dhcp snooping` and `ip arp inspection` for all access VLANs, marking only verified uplinks as `trust`.",
                    "Enable `switchport port-security` (with `maximum` MAC limits and `violation restrict`), `ip verify source`, and `storm-control` on edge access ports.",
                ],
            )

    if l2_access or l2_trunks or "spanning-tree" in low:
        stp_issues: list[str] = []
        if "rapid" not in stp_mode.lower() and "mst" not in stp_mode.lower():
            stp_issues.append(f"Spanning-tree mode is `{stp_mode}` instead of `rapid-pvst` or `mst`.")
        no_bpdu = [i["name"] for i in l2_access if not i["bpduguard"]]
        if not has_bpduguard_def and no_bpdu:
            stp_issues.append(f"Global `spanning-tree portfast bpduguard default` is not enabled, and {len(no_bpdu)} access port(s) lack per-port BPDU Guard.")
        if not any(i["rootguard"] for i in active_intfs):
            stp_issues.append("No `spanning-tree guard root` configured on downstream trunk/distribution ports.")
        if stp_issues:
            add_finding(
                "High",
                "Spanning Tree Protocol (STP) Manipulation Risk (Missing BPDU Guard / Root Guard)",
                [f"STP Config (line {_find_line(lines, r'^spanning-tree') or 1})"],
                stp_issues,
                "Without BPDU Guard and Root Guard, rogue switches or spoofed BPDUs plugged into edge ports can trigger STP root re-elections, topology loops, or traffic interception.",
                [
                    "Set `spanning-tree mode rapid-pvst` (or `mst`) and enable `spanning-tree portfast default` + `spanning-tree portfast bpduguard default`.",
                    "Apply `spanning-tree guard root` on downstream distribution/access-facing trunk interfaces.",
                ],
            )

    if not ntp_servers or not syslog_hosts or not has_timestamps:
        ev = []
        if not ntp_servers:
            ev.append("No `ntp server` configured (`clock` unsynchronized).")
        elif not ntp_auth:
            ev.append(f"NTP servers configured (`{', '.join(ntp_servers)}`) without `ntp authenticate`.")
        if not syslog_hosts:
            ev.append("No remote `logging host` (Syslog/SIEM) server configured.")
        if not has_timestamps:
            ev.append("`service timestamps log datetime msec` is not enabled.")
        add_finding(
            "High" if (not ntp_servers and not syslog_hosts) else "Medium",
            "Missing NTP Synchronization and/or Centralized Syslog Telemetry",
            [f"Logging / NTP (line {_find_line(lines, r'^(?:ntp|logging)') or 1})"],
            ev,
            "Missing NTP and centralized syslog prevents accurate forensic timeline reconstruction, hides link/auth/port-security alerts, and breaks SIEM correlation.",
            [
                "Configure redundant authenticated internal NTP servers (`ntp authenticate`, `ntp server <ip>`).",
                "Configure `logging host <siem_ip>`, `logging trap informational`, and `service timestamps log datetime msec`.",
            ],
        )

    svc_issues: list[str] = []
    if not has_banner:
        svc_issues.append("No legal/authorization `banner motd` or `banner login` configured.")
    if not cdp_disabled:
        unprotected_cdp = [i["name"] for i in active_intfs if not i["no_cdp"]]
        if unprotected_cdp:
            svc_issues.append(f"CDP is globally enabled (`no cdp run` missing) across {len(unprotected_cdp)} active interface(s).")
    if lldp_enabled:
        svc_issues.append("LLDP is globally enabled (`lldp run`); verify edge ports disable LLDP transmission.")
    if small_servers:
        svc_issues.append("Legacy `tcp/udp-small-servers` are not explicitly disabled.")
    if source_route_enabled and "ios" in vendor.lower():
        svc_issues.append("`no ip source-route` is missing (IP source routing enabled by default on some platforms).")
    if bootp_enabled and "ios" in vendor.lower():
        svc_issues.append("`no ip bootp server` is missing.")
    svis_proxy_arp = [i["name"] for i in svi_intfs if not i["proxy_arp_disabled"] or not i["redirects_disabled"]]
    if svis_proxy_arp:
        svc_issues.append(f"SVI interface(s) `{', '.join(svis_proxy_arp)}` lack `no ip proxy-arp` / `no ip redirects`.")

    if svc_issues:
        add_finding(
            "Medium",
            "Unnecessary Services, Discovery Protocol Leakage (CDP/LLDP) & SVI Hardening Gaps",
            ["Global Services / SVIs"],
            svc_issues,
            "Global CDP/LLDP broadcasts hardware, OS version, and management IP details to connected endpoints; ICMP redirects and proxy-ARP on SVIs facilitate L3 traffic manipulation.",
            [
                "Add a legal authorization `banner login` / `banner motd`.",
                "Disable CDP/LLDP on untrusted edge access ports (or globally with `no cdp run` if unused), and disable `ip source-route`, `ip bootp server`, `ip proxy-arp`, and `ip redirects` on SVIs.",
            ],
        )

    no_desc = [i["name"] for i in active_intfs if not i["description"] and i["type"] != "loopback"]
    if unused_no_shut or no_desc:
        ev = []
        if unused_no_shut:
            ev.append(f"{len(unused_no_shut)} active interface(s) are `no shutdown` without description, IP, or explicit switchport mode: `{', '.join(x['name'] for x in unused_no_shut[:10])}`.")
        if no_desc:
            ev.append(f"{len(no_desc)}/{len(active_intfs)} active interface(s) lack a `description`.")
        add_finding(
            "Low",
            "Port Hygiene Gaps (Active Unconfigured Ports & Missing Interface Descriptions)",
            ["Interfaces"],
            ev,
            "Active unused switchports provide immediate physical network access if left un-shutdown in default VLAN 1; missing descriptions slow incident response.",
            [
                "Administratively `shutdown` all unused switchports, assign them to an isolated blackhole VLAN, and add clear descriptions on all active ports.",
            ],
        )

    # =========================================================================
    # CIS BENCHMARK COMPARISON (CIS Cisco IOS / Network Switch Benchmark)
    # =========================================================================
    vty_only = [ln for ln in vty_con_lines if "vty" in ln["name"].lower()]
    vty_telnet = [ln["name"] for ln in vty_only if (ln["transport_input"] is None or "telnet" in ln["transport_input"] or "all" in ln["transport_input"])]
    vty_no_acl = [ln["name"] for ln in vty_only if not ln["access_class"]]
    vty_bad_to = [ln["name"] for ln in vty_con_lines if not ln["exec_timeout"] or ln["exec_timeout"] == (0, 0)]
    unprotected_cdp_all = [i["name"] for i in active_intfs if not i["no_cdp"]]
    l2_active_count = len(l2_access) + len(l2_trunks)

    cis_controls = [
        _cis_ctrl(
            "CIS-1.1.1", "1. Management Plane & AAA", "L1",
            "Enable `aaa new-model`",
            "PASS" if has_aaa_new_model else "FAIL",
            "`aaa new-model` enabled globally",
            "Enabled" if has_aaa_new_model else "Not configured",
            "Configure `aaa new-model` globally.",
        ),
        _cis_ctrl(
            "CIS-1.1.2", "1. Management Plane & AAA", "L1",
            "Configure centralized AAA (TACACS+/RADIUS) & strong local secrets",
            "PASS" if (has_tacacs_radius and not weak_creds and has_svc_pw_enc) else ("PARTIAL" if (has_tacacs_radius or not weak_creds) else "FAIL"),
            "TACACS+/RADIUS configured, `service password-encryption`, no Type-0/7 passwords",
            f"External AAA={has_tacacs_radius}, weak creds={len(weak_creds)}, svc-pw-enc={has_svc_pw_enc}",
            "Configure TACACS+/RADIUS, replace Type-0/7 passwords with `secret`, and enable `service password-encryption`.",
        ),
        _cis_ctrl(
            "CIS-1.2.1", "1. Management Plane & AAA", "L1",
            "Enforce SSHv2 only (`transport input ssh`, `ip ssh version 2`) on VTY lines",
            "PASS" if (vty_only and not vty_telnet and has_ssh_v2) else ("PARTIAL" if (not vty_telnet or has_ssh_v2) else "FAIL"),
            "`transport input ssh` on all `line vty` and `ip ssh version 2`",
            f"VTY Telnet/unrestricted={len(vty_telnet)}/{len(vty_only)}, SSHv2={has_ssh_v2}",
            "Set `transport input ssh` on all VTY lines and `ip ssh version 2` globally.",
        ),
        _cis_ctrl(
            "CIS-1.2.2", "1. Management Plane & AAA", "L1",
            "Apply VTY `access-class` ACL and finite `exec-timeout`",
            "PASS" if (vty_only and not vty_no_acl and not vty_bad_to) else ("PARTIAL" if (not vty_no_acl or not vty_bad_to) else "FAIL"),
            "`access-class <ACL> in` on VTY lines and `exec-timeout <= 15 0` on all lines",
            f"Missing VTY ACL={len(vty_no_acl)}, missing/infinite exec-timeout={len(vty_bad_to)}",
            "Bind management `access-class` to VTY lines and set `exec-timeout 10 0`.",
        ),
        _cis_ctrl(
            "CIS-1.3.1", "1. Management Plane & AAA", "L1",
            "Configure authorized-use `banner motd` / `banner login`",
            "PASS" if has_banner else "FAIL",
            "Legal login/MOTD banner configured",
            "Configured" if has_banner else "Not configured",
            "Add `banner login` / `banner motd` with authorized-use warning.",
        ),
        _cis_ctrl(
            "CIS-2.1.1", "2. Global Services", "L1",
            "Disable HTTP server, source-routing, BOOTP & small servers",
            "PASS" if (not http_enabled and (not https_enabled or http_acl) and not small_servers and not source_route_enabled and not bootp_enabled) else ("PARTIAL" if not http_enabled else "FAIL"),
            "`no ip http server`, `no ip source-route`, `no ip bootp server`, `no service tcp/udp-small-servers`",
            f"http={http_enabled}, https_acl={http_acl if https_enabled else 'n/a'}, source-route={source_route_enabled}, bootp={bootp_enabled}",
            "Run `no ip http server`, `no ip source-route`, `no ip bootp server`, and restrict HTTPS via `ip http access-class`.",
        ),
        _cis_ctrl(
            "CIS-2.1.2", "2. Global Services", "L1",
            "Disable CDP/LLDP globally or on untrusted edge ports",
            "PASS" if (cdp_disabled or not unprotected_cdp_all) else "FAIL",
            "`no cdp run` globally or `no cdp enable` on edge ports",
            f"CDP={'disabled' if cdp_disabled else f'enabled on {len(unprotected_cdp_all)} intfs'}, LLDP={'on' if lldp_enabled else 'off'}",
            "Configure `no cdp run` globally or disable CDP/LLDP on untrusted edge ports.",
        ),
        _cis_ctrl(
            "CIS-2.2.1", "2. Logging & Time", "L1",
            "Enable remote Syslog and `service timestamps log datetime`",
            "PASS" if (syslog_hosts and has_timestamps) else ("PARTIAL" if (syslog_hosts or has_timestamps) else "FAIL"),
            "Remote `logging host` and `service timestamps log datetime msec`",
            f"Syslog hosts={len(syslog_hosts)}, timestamps={has_timestamps}",
            "Configure `logging host <siem_ip>` and `service timestamps log datetime msec`.",
        ),
        _cis_ctrl(
            "CIS-2.3.1", "2. Logging & Time", "L1",
            "Configure authenticated NTP (`ntp authenticate`)",
            "PASS" if (ntp_servers and ntp_auth) else ("PARTIAL" if ntp_servers else "FAIL"),
            "`ntp authenticate` with redundant `ntp server` entries",
            f"NTP servers={len(ntp_servers)}, ntp_authenticate={ntp_auth}",
            "Configure `ntp authenticate` and trusted internal `ntp server` peers.",
        ),
        _cis_ctrl(
            "CIS-2.5.1", "2. SNMP", "L1",
            "Eliminate SNMPv1/v2c communities and enforce SNMPv3",
            "PASS" if not snmp_communities else "FAIL",
            "Zero `snmp-server community` entries; SNMPv3 `authPriv` if enabled",
            f"v1/v2c communities={len(snmp_communities)}, SNMPv3 users={len(snmp_v3_users)}",
            "Remove all `snmp-server community` entries and migrate to SNMPv3 `authPriv`.",
        ),
        _cis_ctrl(
            "CIS-3.1.1", "3. SVI & Routing Plane", "L1",
            "Disable `ip proxy-arp` and `ip redirects` on SVIs",
            "N/A" if not svi_intfs else ("PASS" if not svis_proxy_arp else "FAIL"),
            "`no ip proxy-arp` and `no ip redirects` on all SVI interfaces",
            f"{len(svis_proxy_arp)}/{len(svi_intfs)} SVI(s) missing `no ip proxy-arp`/`no ip redirects`",
            "Add `no ip proxy-arp` and `no ip redirects` on every SVI.",
        ),
        _cis_ctrl(
            "CIS-L2.1", "4. L2 Switch Hardening", "L1",
            "Eliminate VLAN 1, prune trunks, disable DTP & tag native VLAN",
            "N/A" if not l2_active_count else ("PASS" if not l2_issues else "FAIL"),
            "No access/native VLAN 1, pruned trunks, `switchport nonegotiate`, `vlan dot1q tag native`",
            f"{len(l2_issues)} L2 VLAN/DTP gap(s) detected" if l2_issues else "All active L2 ports hardened",
            "Move off VLAN 1, prune trunk VLANs, add `switchport nonegotiate`, and enable `vlan dot1q tag native`.",
        ),
        _cis_ctrl(
            "CIS-L2.2", "4. L2 Switch Hardening", "L1",
            "Enable Rapid STP (`rapid-pvst`/`mst`), BPDU Guard & Root Guard",
            "N/A" if not (l2_active_count or "spanning-tree" in low) else ("PASS" if not stp_issues else "FAIL"),
            "Rapid-PVST/MST, `spanning-tree portfast bpduguard default`, and Root Guard on uplinks",
            f"mode={stp_mode}, BPDU Guard Def={has_bpduguard_def}",
            "Set `spanning-tree mode rapid-pvst`, `bpduguard default`, and `guard root` on downstream trunks.",
        ),
        _cis_ctrl(
            "CIS-L2.3", "4. L2 Switch Hardening", "L2",
            "Enable DHCP Snooping, DAI, Port Security & Storm Control",
            "N/A" if not l2_active_count else (
                "PASS" if (has_dhcp_snoop and m_dhcp_vlans and has_dai and all(i["port_security"] for i in l2_access) and all(i["storm_control"] for i in (l2_access + l2_trunks)))
                else ("PARTIAL" if (has_dhcp_snoop or has_dai or any(i["port_security"] for i in l2_access) or any(i["storm_control"] for i in (l2_access + l2_trunks))) else "FAIL")
            ),
            "`ip dhcp snooping`, `ip arp inspection`, `port-security`, and `storm-control`",
            f"DHCP Snoop={has_dhcp_snoop}, DAI={has_dai}",
            "Enable `ip dhcp snooping`, `ip arp inspection`, `switchport port-security`, and `storm-control`.",
        ),
    ]
    cis_benchmark = _finalize_cis_benchmark(f"CIS Cisco IOS / Network Switch Benchmark ({vendor})", cis_controls)

    sev_counts = {
        "Critical": sum(1 for f in findings if f.severity == "Critical"),
        "High": sum(1 for f in findings if f.severity == "High"),
        "Medium": sum(1 for f in findings if f.severity == "Medium"),
        "Low": sum(1 for f in findings if f.severity == "Low"),
    }

    return {
        "device_kind": "switch",
        "vendor": vendor,
        "filename": filename,
        "audit_date": now.strftime("%B %d, %Y"),
        "total_lines": len(lines),
        "hostname": hostname,
        "os_version": os_version,
        "system": {
            "aaa_new_model": has_aaa_new_model,
            "tacacs_radius": has_tacacs_radius,
            "svc_pw_enc": has_svc_pw_enc,
            "ssh_v2": has_ssh_v2,
            "http_enabled": http_enabled,
            "https_enabled": https_enabled,
            "http_acl": http_acl,
            "snmp_communities": snmp_communities,
            "snmp_v3_users": snmp_v3_users,
            "stp_mode": stp_mode,
            "bpduguard_default": has_bpduguard_def,
            "dhcp_snooping": has_dhcp_snoop,
            "dai": has_dai,
            "ntp_servers": ntp_servers,
            "ntp_auth": ntp_auth,
            "syslog_hosts": syslog_hosts,
            "timestamps": has_timestamps,
            "banner": has_banner,
            "cdp_disabled": cdp_disabled,
        },
        "counts": {
            "interfaces": len(interfaces),
            "active_interfaces": len(active_intfs),
            "access_ports": len(l2_access),
            "trunk_ports": len(l2_trunks),
            "svis": len(svi_intfs),
            "vlans": len(vlans),
            "vty_con_lines": len(vty_con_lines),
        },
        "vlans": vlans,
        "interfaces": interfaces,
        "vty_con_lines": vty_con_lines,
        "severity_counts": sev_counts,
        "cis_benchmark": cis_benchmark,
        "findings": [
            {
                "fid": f.fid,
                "severity": f.severity,
                "title": f.title,
                "locations": f.locations,
                "evidence": f.evidence,
                "impact": f.impact,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
