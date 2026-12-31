"""PAN-OS XML firewall configuration auditor.

Parses standalone or Panorama-merged PAN-OS XML configurations and evaluates
system hardening, management plane, certificates, SSL decryption, GlobalProtect,
zones/DoS, VPN cryptography, routing/DHCP, security/NAT/PBF/SD-WAN rules,
logging, and object hygiene.
"""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


RISKY_ALLOW_APPS_OR_CATS = {"metasploit", "massgrave"}


@dataclass
class Finding:
    """Represents a single categorized security or hygiene finding."""

    fid: str
    severity: str  # Critical, High, Medium, Low
    title: str
    locations: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    impact: str = ""
    remediation: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)      # PAN-OS configure-mode commands (set/delete/move/commit)
    diagnostics: list[str] = field(default_factory=list)   # PAN-OS operational-mode commands (show/test/ping/request)


def _find_section_line_map(lines: list[str]) -> dict[str, int]:
    """Locate first occurrence line numbers for common PAN-OS XML tags."""
    targets = [
        "<mgt-config",
        "<password-complexity",
        "<certificate",
        "<ssl-tls-service-profile",
        "<authentication-profile",
        "<local-user-database",
        "<ssl-decrypt",
        "<deviceconfig",
        "<update-schedule",
        "<dns-setting",
        "<snmp-setting",
        "<admin-lockout",
        "<high-availability",
        "<interface-management-profile",
        "<zone-protection-profile",
        "<ike",
        "<virtual-router",
        "<dhcp",
        "<dns-proxy",
        "<zone",
        "<global-protect",
        "<security",
        "<nat",
        "<pbf",
        "<sdwan",
        "<dos",
        "<profile-group",
        "<profiles",
        "<log-settings",
    ]
    found: dict[str, int] = {}
    for idx, line in enumerate(lines, 1):
        for t in targets:
            if t not in found and t in line:
                found[t] = idx
    return found


def _find_entry_lines(lines: list[str], section_tag: str) -> dict[str, tuple[int, int]]:
    """Map <entry name="..."> within a parent section tag to (start_line, end_line)."""
    mapping: dict[str, tuple[int, int]] = {}
    in_sec = False
    sec_depth = 0
    pat_open = re.compile(rf"<{re.escape(section_tag)}(?:\s+[^>]*)?>")
    pat_close = re.compile(rf"</{re.escape(section_tag)}>")
    pat_entry = re.compile(r'<entry\s+name="([^"]+)"')
    entry_open = re.compile(r"<entry(?:\s+[^>]*)?(?<!/)>")
    entry_close = re.compile(r"</entry>")

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if not in_sec:
            if pat_open.search(line) and not re.search(rf"<{re.escape(section_tag)}[^>]*/>", line):
                in_sec = True
                sec_depth = 1
        else:
            sec_depth += len(pat_open.findall(line)) - len(pat_close.findall(line))
            if sec_depth <= 0:
                in_sec = False
                i += 1
                continue
            m = pat_entry.search(line)
            if m and "<rules" not in line:
                ename = m.group(1)
                start = i + 1
                sub_depth = 0
                for j in range(i, n):
                    lj = lines[j]
                    sub_depth += len(entry_open.findall(lj))
                    sub_depth -= len(entry_close.findall(lj))
                    if sub_depth <= 0:
                        mapping.setdefault(ename, (start, j + 1))
                        break
        i += 1
    return mapping


def _parse_panos_cert_date(date_str: str | None) -> datetime | None:
    """Parse PAN-OS certificate timestamp such as 'Jun 20 13:27:21 2026 GMT'."""
    if not date_str:
        return None
    cleaned = re.sub(r"\s+", " ", date_str.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _is_public_ipv4(ip_or_cidr: str) -> bool:
    """Return True if an IPv4 address/CIDR is publicly routable (not RFC1918/link-local/loopback)."""
    raw = ip_or_cidr.strip()
    if not raw or not re.match(r"^\d+\.\d+\.\d+\.\d+(?:/\d+)?$", raw):
        return False
    try:
        net = ipaddress.ip_network(raw, strict=False)
        return not (
            net.is_private
            or net.is_loopback
            or net.is_link_local
            or net.is_multicast
            or net.is_unspecified
            or net.is_reserved
        )
    except ValueError:
        return False


def _has_host_bits_set(cidr: str) -> bool:
    """Return True if a CIDR string like 192.168.1.1/24 has host bits set (mask < 32)."""
    if "/" not in cidr:
        return False
    try:
        ipaddress.ip_network(cidr.strip(), strict=True)
        return False
    except ValueError:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
            return net.prefixlen < 32
        except ValueError:
            return False


def _members(elem: ET.Element | None, xpath: str) -> list[str]:
    if elem is None:
        return []
    node = elem.find(xpath)
    if node is None:
        return []
    return [m.text.strip() for m in node.findall("member") if m.text and m.text.strip()]


def _collect_rules(vsys: ET.Element | None, shared: ET.Element | None, rtype: str) -> list[tuple[str, ET.Element]]:
    """Collect rules across shared pre-rulebase, vsys rulebase, and shared post-rulebase."""
    collected: list[tuple[str, ET.Element]] = []
    if shared is not None:
        for e in shared.findall(f"./pre-rulebase/{rtype}/rules/entry"):
            collected.append(("pre", e))
    if vsys is not None:
        for e in vsys.findall(f"./rulebase/{rtype}/rules/entry"):
            collected.append(("vsys", e))
    if shared is not None:
        for e in shared.findall(f"./post-rulebase/{rtype}/rules/entry"):
            collected.append(("post", e))
    return collected


def audit_panos_xml(xml_text: str, filename: str = "config.xml") -> dict[str, Any]:
    """Run a comprehensive audit on a PAN-OS XML configuration string."""
    lines = xml_text.splitlines()
    root = ET.fromstring(xml_text)
    if root.tag != "config":
        raise ValueError(f"Expected root tag <config>, got <{root.tag}>")

    now = datetime.now(timezone.utc)
    sec_lines = _find_section_line_map(lines)
    sec_rule_lines = _find_entry_lines(lines, "security")
    nat_rule_lines = _find_entry_lines(lines, "nat")
    pbf_rule_lines = _find_entry_lines(lines, "pbf")
    sdwan_rule_lines = _find_entry_lines(lines, "sdwan")
    dos_rule_lines = _find_entry_lines(lines, "dos")

    dev = root.find("./devices/entry")
    shared = root.find("shared")
    mgt_config = root.find("mgt-config")
    dc_sys = dev.find("./deviceconfig/system") if dev is not None else None
    dc_set = dev.find("./deviceconfig/setting") if dev is not None else None
    dc_ha = dev.find("./deviceconfig/high-availability") if dev is not None else None
    net = dev.find("network") if dev is not None else None
    vsys = dev.find("./vsys/entry") if dev is not None else None

    hostname = (dc_sys.findtext("hostname") if dc_sys is not None else None) or root.attrib.get("ptpl") or "PaloAlto-FW"
    panos_version = root.attrib.get("version", "Unknown")
    detail_version = root.attrib.get("detail-version", "")
    template_name = root.attrib.get("ptpl") or (dev.attrib.get("ptpl") if dev is not None else None) or "Standalone"
    panorama_srv = dc_sys.findtext("./panorama/local-panorama/panorama-server") if dc_sys is not None else None

    # --- System & Management ---
    mgmt_ip = dc_sys.findtext("ip-address") if dc_sys is not None else None
    mgmt_mask = dc_sys.findtext("netmask") if dc_sys is not None else None
    mgmt_gw = dc_sys.findtext("default-gateway") if dc_sys is not None else None
    mgmt_permitted = [e.attrib.get("name", "") for e in dc_sys.findall("./permitted-ip/entry")] if dc_sys is not None else []
    mgmt_tls_prof = dc_sys.findtext("ssl-tls-service-profile") if dc_sys is not None else None
    timezone_str = dc_sys.findtext("timezone") if dc_sys is not None else None
    ack_banner = dc_sys.findtext("ack-login-banner") if dc_sys is not None else None
    login_banner = dc_sys.findtext("login-banner") if dc_sys is not None else None

    disable_http = dc_sys.findtext("./service/disable-http") if dc_sys is not None else None
    disable_telnet = dc_sys.findtext("./service/disable-telnet") if dc_sys is not None else None
    ssh_profile = dc_sys.findtext("./ssh/mgmt/server-profile") if dc_sys is not None else None

    dns_pri = dc_sys.findtext("./dns-setting/servers/primary") if dc_sys is not None else None
    dns_sec = dc_sys.findtext("./dns-setting/servers/secondary") if dc_sys is not None else None

    ntp_pri = dc_sys.findtext("./ntp-servers/primary-ntp-server/ntp-server-address") if dc_sys is not None else None
    ntp_sec = dc_sys.findtext("./ntp-servers/secondary-ntp-server/ntp-server-address") if dc_sys is not None else None
    ntp_pri_auth = [c.tag for c in dc_sys.findall("./ntp-servers/primary-ntp-server/authentication-type/*")] if dc_sys is not None else []

    # Dynamic update schedules
    upd_threats = [c.tag for c in dc_sys.findall("./update-schedule/threats/recurring/*") if c.tag != "sync-to-peer"] if dc_sys is not None else []
    upd_av = [c.tag for c in dc_sys.findall("./update-schedule/anti-virus/recurring/*") if c.tag != "sync-to-peer"] if dc_sys is not None else []
    upd_wf = [c.tag for c in dc_sys.findall("./update-schedule/wildfire/recurring/*") if c.tag != "sync-to-peer"] if dc_sys is not None else []

    # Admin lockout & idle timeout
    idle_timeout = dc_set.findtext("./management/idle-timeout") if dc_set is not None else None
    admin_lockout_attempts = dc_set.findtext("./management/admin-lockout/failed-attempts") if dc_set is not None else None
    admin_lockout_time = dc_set.findtext("./management/admin-lockout/lockout-time") if dc_set is not None else None

    # SNMP
    snmp_v2c = dc_sys.findtext("./snmp-setting/access-setting/version/v2c/snmp-community-string") if dc_sys is not None else None
    snmp_v3_users = [e.attrib.get("name", "") for e in dc_sys.findall("./snmp-setting/access-setting/version/v3/users/entry")] if dc_sys is not None else []

    # Users & Password Complexity
    admin_users = []
    if mgt_config is not None:
        for u in mgt_config.findall("./users/entry"):
            admin_users.append({
                "name": u.attrib.get("name", ""),
                "roles": [c.tag for c in u.findall("./permissions/role-based/*")],
                "auth_profile": u.findtext("authentication-profile"),
                "hash_prefix": (u.findtext("phash") or "")[:4],
            })
    pc_el = mgt_config.find("password-complexity") if mgt_config is not None else None
    pc_enabled = pc_el.findtext("enabled") if pc_el is not None else None
    pc_min_len = int(pc_el.findtext("minimum-length") or 0) if pc_el is not None else 0
    pc_upper = pc_el.findtext("minimum-uppercase-letters") if pc_el is not None else None
    pc_lower = pc_el.findtext("minimum-lowercase-letters") if pc_el is not None else None
    pc_num = pc_el.findtext("minimum-numeric-letters") if pc_el is not None else None
    pc_spec = pc_el.findtext("minimum-special-characters") if pc_el is not None else None
    pc_expiry = pc_el.findtext("./password-change/expiration-period") if pc_el is not None else None

    # HA
    ha_enabled = (dc_ha.findtext("enabled") == "yes") if dc_ha is not None else False
    ha_mode = "Active/Passive" if (dc_ha is not None and dc_ha.find("./group/mode/active-passive") is not None) else (
        "Active/Active" if (dc_ha is not None and dc_ha.find("./group/mode/active-active") is not None) else "Disabled"
    )
    ha_preemptive = (dc_ha.findtext("./group/election-option/preemptive") == "yes") if dc_ha is not None else False
    ha_hb_backup = (dc_ha.findtext("./group/election-option/heartbeat-backup") == "yes") if dc_ha is not None else False
    ha1_ip = dc_ha.findtext("./interface/ha1/ip-address") if dc_ha is not None else None
    ha2_ip = dc_ha.findtext("./interface/ha2/ip-address") if dc_ha is not None else None
    ha1_port = dc_ha.findtext("./interface/ha1/port") if dc_ha is not None else None
    ha2_port = dc_ha.findtext("./interface/ha2/port") if dc_ha is not None else None
    ha1_enc = (dc_ha.findtext("./interface/ha1/encryption/enabled") == "yes") if dc_ha is not None else False
    ha1_backup = dc_ha.find("./interface/ha1-backup") if dc_ha is not None else None
    ha2_backup = dc_ha.find("./interface/ha2-backup") if dc_ha is not None else None
    ha_has_backup = (ha1_backup is not None and len(list(ha1_backup)) > 0) or (ha2_backup is not None and len(list(ha2_backup)) > 0)

    # --- Shared Auth, Certs, SSL-Decrypt, Log Settings ---
    local_vpn_users = [u.attrib.get("name", "") for u in shared.findall("./local-user-database/user/entry")] if shared is not None else []
    local_vpn_groups = [
        (g.attrib.get("name", ""), _members(g, "user"))
        for g in (shared.findall("./local-user-database/user-group/entry") if shared is not None else [])
    ]
    auth_profiles = []
    if shared is not None:
        for ap in shared.findall("./authentication-profile/entry"):
            auth_profiles.append({
                "name": ap.attrib.get("name", ""),
                "methods": [c.tag for c in ap.findall("./method/*")],
                "mfa": ap.findtext("./multi-factor-auth/mfa-enable"),
                "lockout": {c.tag: c.text for c in ap.findall("./lockout/*")},
                "allow_list": _members(ap, "allow-list"),
            })

    certs = []
    if shared is not None:
        for c in shared.findall("./certificate/entry"):
            exp_str = c.findtext("not-valid-after")
            exp_dt = _parse_panos_cert_date(exp_str)
            days_left = (exp_dt - now).days if exp_dt else None
            certs.append({
                "name": c.attrib.get("name", ""),
                "ca": c.findtext("ca"),
                "subject": c.findtext("subject"),
                "issuer": c.findtext("issuer"),
                "not_valid_after": exp_str,
                "days_left": days_left,
                "expired": (days_left is not None and days_left < 0),
                "expiring_soon": (days_left is not None and 0 <= days_left <= 60),
            })

    ssl_tls_profiles = []
    if shared is not None:
        for sp in shared.findall("./ssl-tls-service-profile/entry"):
            ssl_tls_profiles.append({
                "name": sp.attrib.get("name", ""),
                "certificate": sp.findtext("certificate"),
                "min_version": sp.findtext("./protocol-settings/min-version"),
                "max_version": sp.findtext("./protocol-settings/max-version"),
            })

    ssl_decrypt_el = shared.find("ssl-decrypt") if shared is not None else None
    fwd_trust_cert = ssl_decrypt_el.findtext("./forward-trust-certificate/rsa") if ssl_decrypt_el is not None else None
    fwd_untrust_cert = ssl_decrypt_el.findtext("./forward-untrust-certificate/rsa") if ssl_decrypt_el is not None else None
    trusted_root_cas = _members(ssl_decrypt_el, "trusted-root-CA")

    # Log settings definitions
    defined_log_profiles: set[str] = set()
    defined_syslog_servers: list[dict[str, str]] = []
    for base in (shared, vsys):
        if base is None:
            continue
        for lp in base.findall("./log-settings/profiles/entry"):
            defined_log_profiles.add(lp.attrib.get("name", ""))
        for sl in base.findall("./log-settings/syslog/entry"):
            for srv in sl.findall("./server/entry"):
                defined_syslog_servers.append({
                    "profile": sl.attrib.get("name", ""),
                    "name": srv.attrib.get("name", ""),
                    "server": srv.findtext("server") or "",
                    "transport": srv.findtext("transport") or "UDP",
                    "port": srv.findtext("port") or "514",
                    "scope": "shared" if base is shared else "vsys",
                })
    # Also map what log-types each log-forwarding profile forwards
    log_profile_types: dict[str, list[str]] = {}
    for base in (shared, vsys):
        if base is None:
            continue
        for lp in base.findall("./log-settings/profiles/entry"):
            lname = lp.attrib.get("name", "")
            ltypes = [m.findtext("log-type") or "" for m in lp.findall("./match-list/entry")]
            log_profile_types[lname] = ltypes
    # Track which scope (shared vs vsys) each log object lives in for CLI paths
    log_obj_scope: dict[tuple[str, str], str] = {}
    for base, bscope in ((shared, "shared"), (vsys, "vsys")):
        if base is None:
            continue
        for lp in base.findall("./log-settings/profiles/entry"):
            log_obj_scope[("profile", lp.attrib.get("name", ""))] = bscope
        for sl in base.findall("./log-settings/syslog/entry"):
            for srv in sl.findall("./server/entry"):
                log_obj_scope[("syslog", srv.attrib.get("name", ""))] = bscope

    # --- Network: Interfaces, Mgmt Profiles, ZPP, Zones, Routing, VPN, DHCP ---
    mgmt_profiles: dict[str, dict[str, Any]] = {}
    zpp_profiles: dict[str, ET.Element] = {}
    interfaces: list[dict[str, Any]] = []
    if net is not None:
        for imp in net.findall("./profiles/interface-management-profile/entry"):
            svcs = [c.tag for c in imp if c.tag != "permitted-ip" and c.text == "yes"]
            pips = [e.attrib.get("name", "") for e in imp.findall("./permitted-ip/entry")]
            mgmt_profiles[imp.attrib.get("name", "")] = {"services": svcs, "permitted_ips": pips}

        for zpp in net.findall("./profiles/zone-protection-profile/entry"):
            zpp_profiles[zpp.attrib.get("name", "")] = zpp

        for eth in net.findall("./interface/ethernet/entry"):
            ename = eth.attrib.get("name", "")
            ips = [e.attrib.get("name", "") for e in eth.findall("./layer3/ip/entry")]
            mp = eth.findtext("./layer3/interface-management-profile")
            mode = [c.tag for c in eth if c.tag not in ("comment", "link-state")]
            interfaces.append({"name": ename, "type": ",".join(mode) or "ethernet", "ips": ips, "mgmt_profile": mp, "comment": eth.findtext("comment")})
            for u in eth.findall("./layer3/units/entry"):
                interfaces.append({
                    "name": u.attrib.get("name", ""),
                    "type": f"subif (vlan {u.findtext('tag')})",
                    "ips": [e.attrib.get("name", "") for e in u.findall("./ip/entry")],
                    "mgmt_profile": u.findtext("interface-management-profile"),
                    "comment": u.findtext("comment"),
                })
        for vlan_u in net.findall("./interface/vlan/units/entry"):
            interfaces.append({
                "name": vlan_u.attrib.get("name", ""),
                "type": "vlan",
                "ips": [e.attrib.get("name", "") for e in vlan_u.findall("./ip/entry")],
                "mgmt_profile": vlan_u.findtext("interface-management-profile"),
                "comment": vlan_u.findtext("comment"),
            })
        for tun in net.findall("./interface/tunnel/units/entry"):
            interfaces.append({
                "name": tun.attrib.get("name", ""),
                "type": "tunnel",
                "ips": [e.attrib.get("name", "") for e in tun.findall("./ip/entry")],
                "mgmt_profile": tun.findtext("interface-management-profile"),
                "comment": tun.findtext("comment"),
            })
        for lb in net.findall("./interface/loopback/units/entry"):
            interfaces.append({
                "name": lb.attrib.get("name", ""),
                "type": "loopback",
                "ips": [e.attrib.get("name", "") for e in lb.findall("./ip/entry")],
                "mgmt_profile": lb.findtext("interface-management-profile"),
                "comment": lb.findtext("comment"),
            })
        for sd in net.findall("./interface/sdwan/units/entry"):
            interfaces.append({
                "name": sd.attrib.get("name", ""),
                "type": "sdwan",
                "ips": [],
                "mgmt_profile": None,
                "comment": sd.findtext("comment"),
            })

    zones: list[dict[str, Any]] = []
    intf_to_zone: dict[str, str] = {}
    if vsys is not None:
        for z in vsys.findall("./zone/entry"):
            zname = z.attrib.get("name", "")
            zintfs = []
            for net_child in z.findall("./network/*"):
                if net_child.tag in ("layer3", "layer2", "virtual-wire", "tap", "tunnel"):
                    zintfs.extend([m.text.strip() for m in net_child.findall("member") if m.text])
            for zi in zintfs:
                intf_to_zone[zi] = zname
            zones.append({
                "name": zname,
                "interfaces": zintfs,
                "zpp": z.findtext("./network/zone-protection-profile"),
                "user_id": z.findtext("enable-user-identification") == "yes",
            })

    # Virtual routers & BGP
    vr_intfs: set[str] = set()
    bgp_enabled = False
    bgp_peers_no_auth: list[dict[str, str]] = []
    if net is not None:
        for vr in net.findall("./virtual-router/entry"):
            vr_name = vr.attrib.get("name", "")
            vr_intfs.update(_members(vr, "interface"))
            bgp = vr.find("./protocol/bgp")
            if bgp is not None and bgp.findtext("enable") == "yes":
                bgp_enabled = True
                for pg in bgp.findall("./peer-group/entry"):
                    pg_name = pg.attrib.get("name", "")
                    for peer in pg.findall("./peer/entry"):
                        if not peer.findtext("auth-profile"):
                            bgp_peers_no_auth.append({
                                "vr": vr_name,
                                "pg": pg_name,
                                "peer": peer.attrib.get("name", ""),
                                "ip": peer.findtext("./peer-address/ip") or "",
                            })

    # IKE & IPSec
    ike_cryptos: dict[str, dict[str, Any]] = {}
    ipsec_cryptos: dict[str, dict[str, Any]] = {}
    ike_gws: list[dict[str, Any]] = []
    ipsec_tunnels: list[dict[str, Any]] = []
    if net is not None:
        for ic in net.findall("./ike/crypto-profiles/ike-crypto-profiles/entry"):
            ike_cryptos[ic.attrib.get("name", "")] = {
                "enc": _members(ic, "encryption"),
                "hash": _members(ic, "hash"),
                "dh": _members(ic, "dh-group"),
            }
        for ipc in net.findall("./ike/crypto-profiles/ipsec-crypto-profiles/entry"):
            ipsec_cryptos[ipc.attrib.get("name", "")] = {
                "enc": _members(ipc, "esp/encryption"),
                "auth": _members(ipc, "esp/authentication"),
                "dh": ipc.findtext("dh-group") or "",
            }
        for gw in net.findall("./ike/gateway/entry"):
            ike_gws.append({
                "name": gw.attrib.get("name", ""),
                "peer": gw.findtext("./peer-address/ip"),
                "ver": gw.findtext("./protocol/version"),
                "ikev1_prof": gw.findtext("./protocol/ikev1/ike-crypto-profile"),
                "ikev2_prof": gw.findtext("./protocol/ikev2/ike-crypto-profile"),
                "dpd1": gw.findtext("./protocol/ikev1/dpd/enable"),
                "dpd2": gw.findtext("./protocol/ikev2/dpd/enable"),
            })
        for tun in net.findall("./tunnel/ipsec/entry"):
            ak = tun.find("auto-key")
            ipsec_tunnels.append({
                "name": tun.attrib.get("name", ""),
                "disabled": tun.findtext("disabled") == "yes",
                "intf": tun.findtext("tunnel-interface"),
                "monitor": tun.findtext("./tunnel-monitor/enable") == "yes",
                "gws": [e.attrib.get("name", "") for e in ak.findall("ike-gateway/entry")] if ak is not None else [],
                "prof": ak.findtext("ipsec-crypto-profile") if ak is not None else None,
                "proxy_ids": [
                    (p.attrib.get("name", ""), p.findtext("local") or "", p.findtext("remote") or "")
                    for p in (ak.findall("proxy-id/entry") if ak is not None else [])
                ],
            })

    # GlobalProtect
    gp_portals = []
    gp_gateways = []
    if vsys is not None:
        for p in vsys.findall("./global-protect/global-protect-portal/entry"):
            gp_portals.append({
                "name": p.attrib.get("name", ""),
                "interface": p.findtext("./portal-config/local-address/interface"),
                "ip": p.findtext("./portal-config/local-address/ip/ipv4"),
                "ssl_profile": p.findtext("./portal-config/ssl-tls-service-profile"),
                "auth_profiles": [e.findtext("authentication-profile") for e in p.findall("./portal-config/client-auth/entry")],
                "save_creds": [e.findtext("save-user-credentials") for e in p.findall("./client-config/configs/entry")],
                "can_change_portal": any(
                    "yes" in _members(e, "./gp-app-config/config/entry[@name='can-change-portal']/value")
                    for e in p.findall("./client-config/configs/entry")
                ),
            })
        for g in vsys.findall("./global-protect/global-protect-gateway/entry"):
            gp_gateways.append({
                "name": g.attrib.get("name", ""),
                "interface": g.findtext("./local-address/interface"),
                "ip": g.findtext("./local-address/ip/ipv4"),
                "ssl_profile": g.findtext("ssl-tls-service-profile"),
                "tunnel": g.findtext("remote-user-tunnel"),
                "auth_profiles": [e.findtext("authentication-profile") for e in g.findall("./client-auth/entry")],
                "full_tunnel": any(
                    "0.0.0.0/0" in _members(rc, "./split-tunneling/access-route")
                    for rc in g.findall("./remote-user-tunnel-configs/entry")
                ),
            })

    # DHCP & DNS Proxy
    dhcp_entries = []
    if net is not None:
        for dh in net.findall("./dhcp/interface/entry"):
            dhcp_entries.append({
                "interface": dh.attrib.get("name", ""),
                "pools": _members(dh, "./server/ip-pool"),
                "dns1": dh.findtext("./server/option/dns/primary"),
                "dns2": dh.findtext("./server/option/dns/secondary"),
                "unlimited_lease": dh.find("./server/option/lease/unlimited") is not None,
                "subnet_mask": dh.findtext("./server/option/subnet-mask"),
            })
    dns_proxy_servers = []
    if net is not None:
        for dp in net.findall("./dns-proxy/entry"):
            dns_proxy_servers.append({
                "name": dp.attrib.get("name", ""),
                "primary": dp.findtext("./default/primary"),
                "secondary": dp.findtext("./default/secondary"),
                "tcp_queries": dp.findtext("./tcp-queries/enabled"),
            })

    # --- Objects (Addresses, Groups, Services) & Usage ---
    addrs: dict[str, dict[str, str]] = {}
    agrps: dict[str, list[str]] = {}
    svcs: dict[str, str] = {}
    sgrps: dict[str, list[str]] = {}
    obj_scope: dict[tuple[str, str], str] = {}
    for base, bscope in ((vsys, "vsys"), (shared, "shared")):
        if base is None:
            continue
        for a in base.findall("./address/entry"):
            an = a.attrib.get("name", "")
            addrs[an] = {c.tag: (c.text or "").strip() for c in a}
            obj_scope[("address", an)] = bscope
        for ag in base.findall("./address-group/entry"):
            agn = ag.attrib.get("name", "")
            agrps[agn] = _members(ag, "static")
            obj_scope[("address-group", agn)] = bscope
        for s in base.findall("./service/entry"):
            sn = s.attrib.get("name", "")
            proto = s.find("protocol")
            svcs[sn] = ET.tostring(proto, encoding="unicode").replace("\n", " ").strip() if proto is not None else ""
            obj_scope[("service", sn)] = bscope
        for sg in base.findall("./service-group/entry"):
            sgn = sg.attrib.get("name", "")
            sgrps[sgn] = _members(sg, "members")
            obj_scope[("service-group", sgn)] = bscope

    ref_texts: set[str] = set()

    def _walk_refs(elem: ET.Element, path: str = "") -> None:
        cur = f"{path}/{elem.tag}"
        if any(cur.endswith(s) for s in ("/address", "/address-group", "/service", "/service-group")):
            if cur.count("/") <= 6:
                return
        if elem.text and elem.text.strip():
            ref_texts.add(elem.text.strip())
        if cur.endswith("/ip/entry") or cur.endswith("/ike-gateway/entry") or cur.endswith("/root-ca/entry"):
            if "name" in elem.attrib:
                ref_texts.add(elem.attrib["name"])
        for c in elem:
            _walk_refs(c, cur)

    _walk_refs(root)
    expanded_refs = set(ref_texts)
    changed = True
    while changed:
        changed = False
        for gname, mems in agrps.items():
            if gname in expanded_refs:
                for m in mems:
                    if m not in expanded_refs:
                        expanded_refs.add(m)
                        changed = True
    for sgname, mems in sgrps.items():
        if sgname in expanded_refs:
            expanded_refs.update(mems)

    unused_addrs = [a for a in addrs if a not in expanded_refs]
    unused_agrps = [g for g in agrps if g not in expanded_refs]
    unused_svcs = [s for s in svcs if s not in expanded_refs]

    # --- Security Profiles & Profile Groups ---
    profile_groups: dict[str, dict[str, list[str]]] = {}
    custom_url_cats: dict[str, list[str]] = {}
    url_profiles: dict[str, dict[str, Any]] = {}
    decryption_profiles: list[dict[str, Any]] = []
    if vsys is not None:
        for pg in vsys.findall("./profile-group/entry"):
            profile_groups[pg.attrib.get("name", "")] = {c.tag: _members(pg, c.tag) for c in pg}
        for uc in vsys.findall("./profiles/custom-url-category/entry"):
            custom_url_cats[uc.attrib.get("name", "")] = _members(uc, "list")
        for uf in vsys.findall("./profiles/url-filtering/entry"):
            ce_disabled = uf.find("./credential-enforcement/mode/disabled") is not None
            url_profiles[uf.attrib.get("name", "")] = {
                "credential_enforcement_disabled": ce_disabled,
                "allow": _members(uf, "allow"),
                "alert": _members(uf, "alert"),
                "block": _members(uf, "block"),
            }
        for dp in vsys.findall("./profiles/decryption/entry"):
            decryption_profiles.append({
                "name": dp.attrib.get("name", ""),
                "min_version": dp.findtext("./ssl-protocol-settings/min-version"),
                "chacha": dp.findtext("./ssl-protocol-settings/enc-algo-chacha20-poly1305"),
            })

    # --- Rulebases ---
    sec_rules: list[dict[str, Any]] = []
    for idx, (scope, r) in enumerate(_collect_rules(vsys, shared, "security"), 1):
        rname = r.attrib.get("name", f"rule-{idx}")
        lr = sec_rule_lines.get(rname)
        from_z = _members(r, "from")
        to_z = _members(r, "to")
        src = _members(r, "source")
        dst = _members(r, "destination")
        app = _members(r, "application")
        svc = _members(r, "service")
        cat = _members(r, "category")
        action = r.findtext("action") or "allow"
        disabled = r.findtext("disabled") == "yes"
        log_setting = r.findtext("log-setting")
        log_start = r.findtext("log-start")
        log_end = r.findtext("log-end")
        prof_grp = _members(r, "./profile-setting/group")
        prof_ind = {c.tag: _members(r, f"./profile-setting/profiles/{c.tag}") for c in r.findall("./profile-setting/profiles/*")}
        neg_src = r.findtext("negate-source") == "yes"
        neg_dst = r.findtext("negate-destination") == "yes"
        desc = (r.findtext("description") or "").strip()

        sec_rules.append({
            "num": idx,
            "scope": scope,
            "name": rname,
            "lines": lr,
            "disabled": disabled,
            "action": action,
            "from": from_z,
            "to": to_z,
            "src": src,
            "dst": dst,
            "neg_src": neg_src,
            "neg_dst": neg_dst,
            "app": app,
            "svc": svc,
            "cat": cat,
            "log_setting": log_setting,
            "log_start": log_start,
            "log_end": log_end,
            "profile_group": prof_grp,
            "profiles_ind": prof_ind,
            "has_profiles": bool(prof_grp or prof_ind),
            "description": desc,
            "verdict": "OK",
        })

    nat_rules: list[dict[str, Any]] = []
    for idx, (scope, r) in enumerate(_collect_rules(vsys, shared, "nat"), 1):
        rname = r.attrib.get("name", f"nat-{idx}")
        nat_type = "DNAT" if r.find("destination-translation") is not None else (
            "SNAT" if r.find("source-translation") is not None else "No-NAT"
        )
        nat_rules.append({
            "num": idx,
            "scope": scope,
            "name": rname,
            "lines": nat_rule_lines.get(rname),
            "type": nat_type,
            "from": _members(r, "from"),
            "to": _members(r, "to"),
            "src": _members(r, "source"),
            "dst": _members(r, "destination"),
            "service": r.findtext("service") or "any",
            "disabled": r.findtext("disabled") == "yes",
            "dnat_addr": r.findtext("./destination-translation/translated-address"),
            "dnat_port": r.findtext("./destination-translation/translated-port"),
            "snat_ip": r.findtext("./source-translation/dynamic-ip-and-port/interface-address/ip"),
        })

    pbf_rules = _collect_rules(vsys, shared, "pbf")
    sdwan_rules = _collect_rules(vsys, shared, "sdwan")
    dos_rules = _collect_rules(vsys, shared, "dos")
    decryption_rules = _collect_rules(vsys, shared, "decryption")
    default_sec_rules = _collect_rules(vsys, shared, "default-security-rules")

    # =========================================================================
    # AUDIT EVALUATION & FINDING GENERATION
    # =========================================================================
    findings: list[Finding] = []
    c_idx, h_idx, m_idx, l_idx = 0, 0, 0, 0

    vsys_name = vsys.attrib.get("name", "vsys1") if vsys is not None else "vsys1"

    def _q(name: str) -> str:
        """Quote a PAN-OS object name for CLI if it contains whitespace."""
        return f'"{name}"' if re.search(r"\s", name) else name

    def _vsys_set(*parts: str) -> str:
        return f"set vsys {vsys_name} " + " ".join(_q(p) for p in parts)

    def _shared_set(*parts: str) -> str:
        return "set shared " + " ".join(_q(p) for p in parts)

    def _obj_path(scope: str, objtype: str, name: str, *rest: str) -> str:
        """Build a set/delete path for a shared or vsys-scoped object."""
        base = f"vsys {vsys_name}" if scope == "vsys" else "shared"
        return " ".join([base, objtype, _q(name), *[_q(p) for p in rest]])

    def _rule_set(scope: str, rtype: str, name: str, *rest: str) -> str:
        """Build a set command for a rulebase rule (vsys or shared pre/post rulebase)."""
        if scope == "vsys":
            return _vsys_set("rulebase", rtype, "rules", name, *rest)
        return _shared_set(f"{scope}-rulebase", rtype, "rules", name, *rest)

    def _rule_xpath(scope: str, name: str) -> str:
        """Build the xpath (no 'set') used by move/delete for a security rule."""
        if scope == "vsys":
            return f"vsys {vsys_name} rulebase security rules {_q(name)}"
        return f"shared {scope}-rulebase security rules {_q(name)}"

    def add_finding(severity: str, title: str, locations: list[str], evidence: list[str], impact: str, remediation: list[str], commands: list[str] | None = None, diagnostics: list[str] | None = None) -> None:
        nonlocal c_idx, h_idx, m_idx, l_idx
        if severity == "Critical":
            c_idx += 1
            fid = f"C{c_idx}"
        elif severity == "High":
            h_idx += 1
            fid = f"H{h_idx}"
        elif severity == "Medium":
            m_idx += 1
            fid = f"M{m_idx}"
        else:
            l_idx += 1
            fid = f"L{l_idx}"
        findings.append(Finding(fid=fid, severity=severity, title=title, locations=locations, evidence=evidence, impact=impact, remediation=remediation, commands=commands or [], diagnostics=diagnostics or []))

    # 1. Public / Weak Management Plane Exposure
    wan_zones = {z["name"] for z in zones if any(k in z["name"].lower() for k in ("untrust", "wan", "internet"))}
    exposed_wan_mgmt = []
    open_lan_mgmt = []
    for intf in interfaces:
        mp_name = intf.get("mgmt_profile")
        if not mp_name or mp_name not in mgmt_profiles:
            continue
        mp = mgmt_profiles[mp_name]
        zname = intf_to_zone.get(intf["name"], "")
        risky_svcs = [s for s in mp["services"] if s in ("http", "https", "ssh", "telnet", "snmp")]
        if zname in wan_zones and risky_svcs:
            exposed_wan_mgmt.append(f"{intf['name']} (zone `{zname}`, profile `{mp_name}`, services={risky_svcs}, permitted-ip={mp['permitted_ips'] or 'ANY'})")
        elif risky_svcs and not mp["permitted_ips"]:
            open_lan_mgmt.append(f"{intf['name']} (zone `{zname or 'unassigned'}`, profile `{mp_name}`, services={risky_svcs})")

    if exposed_wan_mgmt or snmp_v2c:
        ev = []
        f1_cmds: list[str] = []
        if exposed_wan_mgmt:
            ev.append(f"WAN interface(s) expose management services: {'; '.join(exposed_wan_mgmt)}.")
            for intf in interfaces:
                mp_name = intf.get("mgmt_profile")
                if not mp_name or mp_name not in mgmt_profiles:
                    continue
                mp = mgmt_profiles[mp_name]
                zname = intf_to_zone.get(intf["name"], "")
                risky = [s for s in mp["services"] if s in ("http", "https", "ssh", "telnet", "snmp")]
                if zname in wan_zones and risky:
                    for svc in risky:
                        f1_cmds.append(f"set network profiles interface-management-profile {_q(mp_name)} {svc} no")
                    if not mp["permitted_ips"]:
                        f1_cmds.append(f"set network profiles interface-management-profile {_q(mp_name)} permitted-ip <allowlist-entry> <mgmt-host-ip>")
        if snmp_v2c:
            ev.append(f"SNMPv2c enabled with cleartext community string (`{snmp_v2c}`), no SNMPv3 `authPriv` configured.")
            f1_cmds.extend([
                "delete deviceconfig system snmp-setting access-setting version v2c snmp-community-string",
                "set deviceconfig system snmp-setting access-setting version v3 users <v3-user> <auth-privacy-settings>",
            ])
        if f1_cmds:
            f1_cmds.append("commit")
        add_finding(
            "Critical",
            "Administrative Services or Cleartext SNMPv2c Exposed",
            [f"Management Profiles (line {sec_lines.get('<interface-management-profile', '?')})", f"SNMP Setting (line {sec_lines.get('<snmp-setting', '?')})"],
            ev,
            "Publicly reachable administrative UI/SNMP allows external attackers to probe, intercept credentials (HTTP), enumerate device telemetry (SNMPv2c), or brute-force firewall management.",
            [
                "Remove HTTP, HTTPS, SSH, and SNMP from all WAN-facing interface management profiles immediately.",
                "Migrate SNMP from v2c to SNMPv3 (`authPriv` SHA-256 + AES) and rotate community strings.",
                "Restrict management access via explicit `<permitted-ip>` allowlists on internal/out-of-band management interfaces only.",
            ],
            commands=f1_cmds,
            diagnostics=[
                "show config running xpath network/profiles/interface-management-profile",
                "show config running xpath deviceconfig/system/snmp-setting",
                "show config running xpath deviceconfig/system/permitted-ip",
                "show system info",
            ],
        )

    # 2. Rule Shadowing & Broad Any/Any Outbound Permit Rules Above Block/EDL Rules
    active_allow_rules = [r for r in sec_rules if not r["disabled"] and r["action"] == "allow"]
    shadowing_events: list[str] = []
    shadowed_names: set[str] = set()
    shadow_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for i, r_hi in enumerate(sec_rules):
        if r_hi["disabled"] or r_hi["action"] != "allow":
            continue
        for r_lo in sec_rules[i + 1 :]:
            if r_lo["disabled"]:
                continue
            hi_from = set(r_hi["from"])
            hi_to = set(r_hi["to"])
            lo_from = set(r_lo["from"])
            lo_to = set(r_lo["to"])
            zone_sub = (("any" in hi_from or lo_from.issubset(hi_from)) and ("any" in hi_to or lo_to.issubset(hi_to)))
            if not zone_sub:
                continue
            src_sub = "any" in r_hi["src"] or set(r_lo["src"]).issubset(set(r_hi["src"]))
            dst_sub = "any" in r_hi["dst"] or set(r_lo["dst"]).issubset(set(r_hi["dst"]))
            app_sub = "any" in r_hi["app"] or set(r_lo["app"]).issubset(set(r_hi["app"]))
            svc_sub = "any" in r_hi["svc"] or set(r_lo["svc"]).issubset(set(r_hi["svc"]))
            cat_sub = "any" in r_hi["cat"] or set(r_lo["cat"]).issubset(set(r_hi["cat"]))
            if not r_hi["neg_src"] and not r_hi["neg_dst"] and src_sub and dst_sub and app_sub and svc_sub and cat_sub:
                shadowed_names.add(r_lo["name"])
                r_lo["verdict"] = f"Shadowed by #{r_hi['num']}"
                shadowing_events.append(f"Rule #{r_hi['num']} (`{r_hi['name']}`) shadows #{r_lo['num']} (`{r_lo['name']}`, action={r_lo['action']})")
                shadow_pairs.append((r_hi, r_lo))

    # Also check inverted EDL / narrow blocklist rules
    broken_block_rules = []
    broken_fix_cmds: list[str] = []
    for r in sec_rules:
        if r["disabled"] or r["action"] != "deny":
            continue
        rname_l = r["name"].lower()
        if ("inbound" in rname_l or "malicious" in rname_l or "blocklist" in rname_l) and any("malicious" in d.lower() or "block" in d.lower() for d in r["dst"]) and r["src"] == ["any"]:
            broken_block_rules.append(f"Rule #{r['num']} (`{r['name']}`) places blocklist `{r['dst']}` in `<destination>` while `<source>` is `any`, failing to block inbound attackers.")
            r["verdict"] = "Broken (Dst instead of Src)"
            broken_fix_cmds.extend([
                _rule_set(r["scope"], "security", r["name"], "source", *r["dst"]),
                _rule_set(r["scope"], "security", r["name"], "destination", "any"),
                _rule_set(r["scope"], "security", r["name"], "service", "any"),
                _rule_set(r["scope"], "security", r["name"], "application", "any"),
            ])
        elif ("block" in rname_l or "malicious" in rname_l) and r["svc"] != ["any"] and r["svc"] != ["application-default"]:
            broken_block_rules.append(f"Rule #{r['num']} (`{r['name']}`) only denies service `{r['svc']}`, allowing blocklisted IPs on all other ports.")
            r["verdict"] = f"Bypassed (Svc={','.join(r['svc'])})"
            broken_fix_cmds.extend([
                _rule_set(r["scope"], "security", r["name"], "service", "any"),
                _rule_set(r["scope"], "security", r["name"], "application", "any"),
            ])

    if shadowing_events or broken_block_rules:
        sev = "Critical" if (len(shadowing_events) >= 3 or broken_block_rules or any("allow" != r["action"] for r in sec_rules if r["name"] in shadowed_names)) else "High"
        ev = []
        if shadowing_events:
            ev.append(f"Detected **{len(shadowing_events)} rule-shadowing overlap(s)**: " + "; ".join(shadowing_events[:8]) + (" ..." if len(shadowing_events) > 8 else ""))
        ev.extend(broken_block_rules)
        f2_cmds: list[str] = []
        for r_hi, r_lo in shadow_pairs[:8]:
            f2_cmds.append(
                f"move {_rule_xpath(r_lo['scope'], r_lo['name'])} position before {_q(r_hi['name'])}"
            )
        f2_cmds.extend(broken_fix_cmds[:20])
        if f2_cmds:
            f2_cmds.append("commit")
        add_finding(
            sev,
            "Policy Shadowing & Broken Blocklist / EDL Enforcement",
            [f"Security Rulebase (line {sec_lines.get('<security', '?')})"],
            ev,
            "Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.",
            [
                "Place all Threat Intelligence EDL, Country-Block, and DNS Sinkhole deny rules at the top of the rulebase (Positions #1–#6) with `<source>` and `<destination>` properly oriented.",
                "Ensure blocklist rules match `service: any` and `application: any` across all relevant zones.",
                "Narrow or remove overly broad `any -> any` allow rules (or move them below specific deny/allow rules).",
            ],
            commands=f2_cmds,
            diagnostics=[
                "show config running xpath *//rulebase/security/rules",
                "test security-policy-match from <src-zone> to <dst-zone> source <src-ip> destination <dst-ip> protocol tcp destination-port <port>",
                "show session all filter destination <dst-ip>",
            ],
        )

    # 3. Expired / Expiring Certificates & GlobalProtect Single-Factor / No Lockout
    expired_certs = [c for c in certs if c["expired"]]
    expiring_certs = [c for c in certs if c["expiring_soon"]]
    weak_gp_auths = [ap for ap in auth_profiles if "local-database" in ap["methods"] and (ap["mfa"] != "yes" or not ap["lockout"])]

    if expired_certs or (weak_gp_auths and (gp_portals or gp_gateways)):
        ev = []
        locs = []
        rems = []
        if expired_certs or expiring_certs:
            locs.append(f"Certificates (line {sec_lines.get('<certificate', '?')})")
            for c in expired_certs:
                ev.append(f"Certificate `{c['name']}` (`{c['subject']}`) **EXPIRED** on `{c['not_valid_after']}` ({abs(c['days_left'])} days ago).")
            for c in expiring_certs:
                ev.append(f"Certificate `{c['name']}` (`{c['subject']}`) expires soon on `{c['not_valid_after']}` ({c['days_left']} days remaining).")
            rems.append("Immediately renew/replace any expired or expiring certificates (and use trusted enterprise/public PKI for external portals).")
        if weak_gp_auths and (gp_portals or gp_gateways):
            locs.append(f"Auth Profiles (line {sec_lines.get('<authentication-profile', '?')})")
            for ap in weak_gp_auths:
                ev.append(f"Auth Profile `{ap['name']}` uses `local-database` ({len(local_vpn_users)} local users) with `mfa-enable: {ap['mfa'] or 'no'}` and `lockout: {ap['lockout'] or 'NONE'}`.")
            if any("1" in p["save_creds"] for p in gp_portals):
                ev.append("GlobalProtect Portal enables `save-user-credentials: 1`.")
            rems.append("Enforce Multi-Factor Authentication (SAML/RADIUS/Duo/Okta) on all remote access VPN authentication profiles.")
            rems.append("Configure account lockout (`failed-attempts: 5`, `lockout-time: 15`) and disable `save-user-credentials`.")

        f3_cmds: list[str] = []
        for c in (expired_certs + expiring_certs)[:6]:
            for sp in ssl_tls_profiles:
                if sp["certificate"] == c["name"]:
                    f3_cmds.append(_shared_set("ssl-tls-service-profile", sp["name"], "certificate", "<renewed-cert-name>"))
        if weak_gp_auths and (gp_portals or gp_gateways):
            for ap in weak_gp_auths[:6]:
                f3_cmds.extend([
                    _shared_set("authentication-profile", ap["name"], "multi-factor-auth", "mfa-enable", "yes"),
                    _shared_set("authentication-profile", ap["name"], "lockout", "failed-attempts", "5"),
                    _shared_set("authentication-profile", ap["name"], "lockout", "lockout-time", "15"),
                ])
            for p in gp_portals[:6]:
                if "1" in p["save_creds"]:
                    f3_cmds.append(_vsys_set("global-protect", "global-protect-portal", p["name"], "client-config", "configs", "<config-name>", "save-user-credentials", "no"))
        if f3_cmds:
            f3_cmds.append("commit")

        if expired_certs and (weak_gp_auths and (gp_portals or gp_gateways)):
            title = "Expired TLS/VPN Certificates and Single-Factor GlobalProtect Without Lockout"
        elif expired_certs:
            title = "Expired TLS / SSL Certificate(s) Configured on Firewall"
        else:
            title = "Single-Factor GlobalProtect VPN Without Account Lockout"
        add_finding(
            "Critical",
            title,
            locs,
            ev,
            "Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.",
            rems,
            commands=f3_cmds,
            diagnostics=[
                "show config running xpath shared/certificate",
                "show config running xpath shared/ssl-tls-service-profile",
                "show config running xpath shared/authentication-profile",
                "show config running xpath *//global-protect",
            ],
        )

    # 4. SSL Decryption Trust-Bypass & Zero Decryption Rules
    if (fwd_trust_cert and fwd_untrust_cert and fwd_trust_cert == fwd_untrust_cert) or len(decryption_rules) == 0:
        ev = []
        if fwd_trust_cert and fwd_untrust_cert and fwd_trust_cert == fwd_untrust_cert:
            ev.append(f"Both `forward-trust-certificate` and `forward-untrust-certificate` use the **same CA (`{fwd_trust_cert}`)** (line {sec_lines.get('<ssl-decrypt', '?')}).")
        if len(decryption_rules) == 0:
            ev.append("`0` SSL Decryption rules are configured across the rulebase.")
        for dp in decryption_profiles:
            if dp["min_version"] in ("tls1-0", "tls1-1"):
                ev.append(f"Decryption profile `{dp['name']}` permits deprecated `{dp['min_version']}`.")
        f4_cmds: list[str] = []
        if fwd_trust_cert and fwd_untrust_cert and fwd_trust_cert == fwd_untrust_cert:
            f4_cmds.append("set shared ssl-decrypt forward-untrust-certificate rsa <dedicated-untrusted-ca>")
        if len(decryption_rules) == 0:
            f4_cmds.extend([
                _vsys_set("rulebase", "decryption", "rules", "<decryption-rule-name>", "type", "ssl-forward-proxy", "action", "decrypt"),
                _vsys_set("rulebase", "decryption", "rules", "<decryption-rule-name>", "from", "<trust-zone>", "to", "<untrust-zone>", "source", "any", "destination", "any", "service", "any"),
                _vsys_set("rulebase", "decryption", "rules", "<decryption-rule-name>", "profile-setting", "profiles", "decryption", "<decryption-profile>"),
            ])
        for dp in decryption_profiles:
            if dp["min_version"] in ("tls1-0", "tls1-1"):
                f4_cmds.append(_vsys_set("profiles", "decryption", dp["name"], "ssl-protocol-settings", "min-version", "tls1-2"))
        if f4_cmds:
            f4_cmds.append("commit")
        add_finding(
            "Critical" if (fwd_trust_cert and fwd_trust_cert == fwd_untrust_cert) else "High",
            "SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy",
            [f"SSL Decrypt (line {sec_lines.get('<ssl-decrypt', '?')})"],
            ev,
            "Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.",
            [
                "Configure a dedicated, untrusted self-signed CA for `<forward-untrust-certificate>` and never install it in client trust stores.",
                "Deploy phased SSL Forward Proxy & SSL Inbound Inspection decryption rules with minimum TLS 1.2.",
            ],
            commands=f4_cmds,
            diagnostics=[
                "show config running xpath shared/ssl-decrypt",
                "show config running xpath *//rulebase/decryption",
                "show config running xpath *//profiles/decryption",
            ],
        )

    # 5. Uninspected / Unlogged Inbound DNAT & Allow Rules Missing Security Profiles
    unprofiled_allows = [r for r in active_allow_rules if not r["has_profiles"]]
    unlogged_inbound = []
    inbound_unlogged_rules: list[dict[str, Any]] = []
    inbound_seen: set[tuple[str, str]] = set()
    nat_svc_any: list[dict[str, Any]] = []
    for nr in nat_rules:
        if nr["type"] == "DNAT" and not nr["disabled"]:
            # Find matching WAN->LAN/trust rules
            matching_sec = [r for r in active_allow_rules if any(z in wan_zones for z in r["from"]) and any(z not in wan_zones for z in r["to"])]
            for mr in matching_sec:
                if not mr["has_profiles"] or not mr["log_setting"]:
                    unlogged_inbound.append(f"Rule #{mr['num']} (`{mr['name']}`) permitting inbound WAN traffic has profiles={mr['has_profiles']}, log_setting={mr['log_setting'] or 'None'}")
                    key = (mr["scope"], mr["name"])
                    if key not in inbound_seen:
                        inbound_seen.add(key)
                        inbound_unlogged_rules.append(mr)
            if nr["service"] == "any":
                unlogged_inbound.append(f"NAT `{nr['name']}` translates `service: any` -> `{nr['dnat_addr']}:{nr['dnat_port'] or 'same'}`.")
                nat_svc_any.append(nr)

    if unprofiled_allows or unlogged_inbound:
        ev = []
        if unlogged_inbound:
            ev.extend(list(dict.fromkeys(unlogged_inbound))[:6])
        if unprofiled_allows:
            names = ", ".join(f"#{r['num']} `{r['name']}`" for r in unprofiled_allows[:12])
            ev.append(f"**{len(unprofiled_allows)} of {len(active_allow_rules)}** active allow rules have **no Security Profiles**: {names}" + (" ..." if len(unprofiled_allows) > 12 else ""))
        has_crit_inbound = any("profiles=False" in x or "log_setting=None" in x for x in unlogged_inbound)
        f5_cmds: list[str] = [
            _rule_set(r["scope"], "security", r["name"], "profile-setting", "group", next(iter(profile_groups), "<security-profile-group>"))
            for r in unprofiled_allows[:10]
        ]
        for r in inbound_unlogged_rules[:10]:
            if not r["log_setting"]:
                f5_cmds.extend([
                    _rule_set(r["scope"], "security", r["name"], "log-setting", next(iter(defined_log_profiles), "<log-forwarding-profile>")),
                    _rule_set(r["scope"], "security", r["name"], "log-end", "yes"),
                ])
            if not r["has_profiles"]:
                f5_cmds.append(_rule_set(r["scope"], "security", r["name"], "profile-setting", "group", next(iter(profile_groups), "<security-profile-group>")))
        f5_cmds.extend(
            _rule_set(nr["scope"], "nat", nr["name"], "service", "<required-service-object>")
            for nr in nat_svc_any[:5]
        )
        if f5_cmds:
            f5_cmds.append("commit")
        add_finding(
            "Critical" if has_crit_inbound else "High",
            "Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services",
            [f"Security Rules (line {sec_lines.get('<security', '?')})", f"NAT Rules (line {sec_lines.get('<nat', '?')})"],
            ev,
            "Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.",
            [
                "Attach strict Security Profile Groups (AV, IPS, Anti-Spyware with DNS Sinkhole, File Blocking, WildFire) to all allow rules—especially inbound DNAT and VPN/inter-zone rules.",
                "Restrict DNAT NAT rules from `service: any` to explicit required ports and enable log forwarding.",
            ],
            commands=f5_cmds,
            diagnostics=[
                "test security-policy-match from <wan-zone> to <lan-zone> source <public-ip> destination <internal-ip> protocol tcp destination-port <port>",
                "test nat-policy-match source <public-ip> destination <internal-ip> protocol tcp destination-port <port>",
                "show session all filter destination <internal-ip>",
                "show config running xpath *//rulebase/security/rules",
            ],
        )

    # 6. Port-Based NGFW Rules (application: any / service: any)
    app_any_allows = [r for r in active_allow_rules if "any" in r["app"]]
    svc_any_allows = [r for r in active_allow_rules if "any" in r["svc"]]
    if app_any_allows:
        pct_app = round(100 * len(app_any_allows) / max(1, len(active_allow_rules)), 1)
        pct_svc = round(100 * len(svc_any_allows) / max(1, len(active_allow_rules)), 1)
        add_finding(
            "High",
            f"NGFW Operating in Port-Based Mode ({len(app_any_allows)}/{len(active_allow_rules)} Allow Rules Use `application: any`)",
            [f"Security Rules (line {sec_lines.get('<security', '?')})"],
            [
                f"**{len(app_any_allows)} of {len(active_allow_rules)} ({pct_app}%)** active allow rules specify `application: any`.",
                f"**{len(svc_any_allows)} of {len(active_allow_rules)} ({pct_svc}%)** active allow rules specify `service: any`.",
            ],
            "Relying on `application: any` and `service: any` bypasses PAN-OS App-ID enforcement, allowing tunneled applications, unauthorized remote tools, and arbitrary protocols over allowed ports.",
            [
                "Use PAN-OS Policy Optimizer to transition `application: any` rules to explicit App-IDs.",
                "Replace `service: any` with `application-default` or explicit service objects.",
            ],
            commands=(
                [
                    _rule_set(r["scope"], "security", r["name"], "application", "<app-id>")
                    for r in app_any_allows[:10]
                ]
                + [
                    _rule_set(r["scope"], "security", r["name"], "service", "application-default")
                    for r in svc_any_allows[:10]
                ]
                + (["commit"] if app_any_allows or svc_any_allows else [])
            ),
            diagnostics=[
                "show config running xpath *//rulebase/security/rules",
                "test security-policy-match from <src-zone> to <dst-zone> source <src-ip> destination <dst-ip> protocol tcp destination-port <port> application <app-name>",
                "show session all filter application <app-name>",
            ],
        )

    # 7. Logging Blind Spots & Undefined Log Profiles
    no_log_rules = [r for r in sec_rules if not r["disabled"] and not r["log_setting"]]
    undefined_log_refs: dict[str, int] = {}
    for r in sec_rules:
        ls = r["log_setting"]
        if ls and ls not in defined_log_profiles:
            undefined_log_refs[ls] = undefined_log_refs.get(ls, 0) + 1
    log_end_no = [r for r in sec_rules if not r["disabled"] and r["log_end"] == "no"]
    udp_syslogs = [s for s in defined_syslog_servers if s["transport"].upper() == "UDP"]
    partial_log_profiles = [
        (lname, ltypes) for lname, ltypes in log_profile_types.items()
        if "traffic" in ltypes and ("threat" not in ltypes or "url" not in ltypes or "auth" not in ltypes)
    ]

    if no_log_rules or undefined_log_refs or len(default_sec_rules) == 0 or udp_syslogs or partial_log_profiles:
        ev = []
        if no_log_rules:
            ev.append(f"**{len(no_log_rules)} of {len(sec_rules)}** security rules have `log-setting: None`.")
        for uprof, cnt in undefined_log_refs.items():
            ev.append(f"**{cnt} rules** reference log profile `{uprof}`, which is **not defined** in local/merged `<log-settings>` (defined profiles: `{sorted(defined_log_profiles) or 'None'}`).")
        if len(default_sec_rules) == 0:
            ev.append("Default rules (`interzone-default` / `intrazone-default`) are **not overridden**, leaving implicit drops unlogged.")
        if log_end_no:
            ev.append(f"{len(log_end_no)} rule(s) disable `<log-end>no</log-end>`: {[r['name'] for r in log_end_no]}.")
        for s in udp_syslogs:
            ev.append(f"Syslog server `{s['name']}` (`{s['server']}`) uses unencrypted/unreliable **UDP/{s['port']}**.")
        for lname, ltypes in partial_log_profiles:
            ev.append(f"Log profile `{lname}` only forwards `{ltypes}` (missing `threat`, `url`, `auth`, `wildfire`).")
        f7_cmds: list[str] = []
        lp_name = next(iter(defined_log_profiles), "<log-forwarding-profile>")
        for r in no_log_rules[:15]:
            f7_cmds.extend([
                _rule_set(r["scope"], "security", r["name"], "log-setting", lp_name),
                _rule_set(r["scope"], "security", r["name"], "log-end", "yes"),
            ])
        for uprof in list(undefined_log_refs)[:5]:
            for r in [x for x in sec_rules if x["log_setting"] == uprof][:5]:
                f7_cmds.append(_rule_set(r["scope"], "security", r["name"], "log-setting", lp_name))
        if len(default_sec_rules) == 0:
            f7_cmds.extend([
                _vsys_set("rulebase", "security", "rules", "interzone-default", "action", "deny", "log-setting", lp_name, "log-end", "yes"),
                _vsys_set("rulebase", "security", "rules", "intrazone-default", "action", "deny", "log-setting", lp_name, "log-end", "yes"),
            ])
        for s in udp_syslogs[:5]:
            prefix = f"set vsys {vsys_name} " if s.get("scope") == "vsys" else "set shared "
            f7_cmds.append(prefix + f"log-settings syslog {_q(s['profile'])} server {_q(s['name'])} transport TCP")
        for lname, ltypes in partial_log_profiles[:5]:
            missing_types = [t for t in ("threat", "url", "auth", "wildfire") if t not in ltypes]
            scope = log_obj_scope.get(("profile", lname), "vsys")
            prefix = f"set vsys {vsys_name} " if scope == "vsys" else "set shared "
            for t in missing_types[:4]:
                f7_cmds.append(prefix + f"log-settings profiles {_q(lname)} match-list <entry-{t}> log-type {t}")
        if f7_cmds:
            f7_cmds.append("commit")
        add_finding(
            "High",
            "Telemetry Blind Spots, Missing Default-Rule Logging & Unencrypted/Undefined Log Profiles",
            [f"Log Settings (line {sec_lines.get('<log-settings', '?')})"],
            ev,
            "Unlogged rules, silent default drops, undefined log-forwarding profiles, and UDP syslog transport create forensic blind spots and risk dropping or exposing security telemetry.",
            [
                "Attach a verified log-forwarding profile (e.g., `Rakholi-log forward` or TLS syslog) to all security rules with `log-end: yes`.",
                "Override `interzone-default` and `intrazone-default` to enable session-end logging and log forwarding.",
                "Forward all log types (`traffic`, `threat`, `url`, `auth`, `wildfire`, `tunnel`, `decryption`) over TCP or SSL/TLS (port 6514).",
            ],
            commands=f7_cmds,
            diagnostics=[
                "show log type traffic",
                "show log type threat",
                "show log type auth",
                "show config running xpath *//log-settings",
            ],
        )

    # 8. Missing Zone Protection & Missing / Misconfigured DoS Protection
    zones_no_zpp = [z["name"] for z in zones if z["interfaces"] and not z["zpp"]]
    dos_issues = []
    if len(dos_rules) == 0:
        dos_issues.append("`0` DoS Protection rules are configured in the rulebase.")
    else:
        for _, dr in dos_rules:
            to_z = _members(dr, "./to/zone")
            if to_z == ["multicast"]:
                dos_issues.append(f"DoS rule `{dr.attrib.get('name')}` only targets `to: multicast` with action `{[c.tag for c in dr.findall('./action/*')]}`—leaving all unicast WAN/LAN/VPN traffic unprotected.")
    for zname, zpp_el in zpp_profiles.items():
        if zpp_el.find("./flood/tcp-syn/syn-cookies") is None and zpp_el.find("./flood/tcp-syn/red") is not None:
            dos_issues.append(f"Zone Protection profile `{zname}` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.")

    if zones_no_zpp or dos_issues:
        ev = []
        if zones_no_zpp:
            ev.append(f"**{len(zones_no_zpp)} active zone(s)** have no Zone Protection Profile: `{', '.join(zones_no_zpp)}`.")
        ev.extend(dos_issues)
        f8_cmds: list[str] = []
        if not zpp_profiles:
            f8_cmds.append("set network profiles zone-protection-profile <zpp-profile-name> flood tcp-syn syn-cookies yes")
        for zname, zpp_el in zpp_profiles.items():
            if zpp_el.find("./flood/tcp-syn/syn-cookies") is None and zpp_el.find("./flood/tcp-syn/red") is not None:
                f8_cmds.extend([
                    f"set network profiles zone-protection-profile {_q(zname)} flood tcp-syn syn-cookies yes",
                    f"delete network profiles zone-protection-profile {_q(zname)} flood tcp-syn red",
                ])
        for zn in zones_no_zpp[:10]:
            f8_cmds.append(_vsys_set("zone", zn, "network", "zone-protection-profile", next(iter(zpp_profiles), "<zone-protection-profile>")))
        if len(dos_rules) == 0:
            f8_cmds.extend([
                _vsys_set("rulebase", "dos", "rules", "<dos-rule-name>", "from", sorted(wan_zones)[0] if wan_zones else "<wan-zone>", "to", "<protected-zone>", "source", "any", "destination", "any", "action", "protect"),
                _vsys_set("rulebase", "dos", "rules", "<dos-rule-name>", "profile-setting", "group", "<dos-profile-group>"),
            ])
        if f8_cmds:
            f8_cmds.append("commit")
        add_finding(
            "High",
            "Missing Zone Protection Profiles & Incomplete DoS Protection Coverage",
            [f"Zones (line {sec_lines.get('<zone', '?')})", f"DoS Rules (line {sec_lines.get('<dos', '?')})"],
            ev,
            "Zones without Zone Protection or DoS rules lack defense against SYN/UDP/ICMP floods, host sweeps, port scans, and session-exhaustion attacks.",
            [
                "Apply hardened Zone Protection Profiles (with SYN Cookies, flood limits, scan blocking, and spoofed/malformed packet drops) to all active zones.",
                "Ensure DoS Protection rules cover `WAN -> LAN`, `WAN -> WAN` (VPN/Portal endpoints), and VPN zones with `action: protect`.",
            ],
            commands=f8_cmds,
            diagnostics=[
                "show config running xpath network/profiles/zone-protection-profile",
                "show config running xpath *//zone/entry/network/zone-protection-profile",
                "show config running xpath *//rulebase/dos",
            ],
        )

    # 9. Weak Legacy VPN Cryptography & Disabled Tunnel Monitoring
    weak_vpn = []
    weak_ipsec_profs: set[str] = set()
    weak_ike_profs: set[str] = set()
    ike_gws_no_dpd: list[str] = []
    no_mon_tunnels = []
    for t in ipsec_tunnels:
        prof = t["prof"] or "default"
        ipc = ipsec_cryptos.get(prof, {})
        ipc_dh = ipc.get("dh", "").strip()
        if ipc and (ipc_dh in ("group1", "group2", "group5") or "3des" in ipc.get("enc", []) or "sha1" in ipc.get("auth", [])):
            weak_vpn.append(f"IPSec tunnel `{t['name']}` ({'disabled' if t['disabled'] else 'active'}) uses IPSec profile `{prof}` ({ipc}).")
            if t["prof"]:
                weak_ipsec_profs.add(prof)
        for gname in t["gws"]:
            gw = next((g for g in ike_gws if g["name"] == gname), None)
            if gw:
                for ver_key in ("ikev1_prof", "ikev2_prof"):
                    p_name = gw[ver_key] or ("default" if (ver_key == "ikev2_prof" and "ikev2" in (gw["ver"] or "")) else None)
                    if p_name and p_name in ike_cryptos:
                        ic = ike_cryptos[p_name]
                        if any(g in ("group1", "group2", "group5") for g in ic["dh"]) or "3des" in ic["enc"] or "sha1" in ic["hash"]:
                            weak_vpn.append(f"IKE Gateway `{gname}` ({ver_key}) uses `{p_name}` ({ic}).")
                            if gw[ver_key]:
                                weak_ike_profs.add(p_name)
                if gw["dpd2"] == "no":
                    weak_vpn.append(f"IKE Gateway `{gname}` has IKEv2 DPD disabled.")
                    ike_gws_no_dpd.append(gname)
        if not t["disabled"] and not t["monitor"]:
            no_mon_tunnels.append(t["name"])

    if weak_vpn or no_mon_tunnels:
        ev = list(dict.fromkeys(weak_vpn))[:8]
        if no_mon_tunnels:
            ev.append(f"Active IPSec tunnel(s) have `tunnel-monitor` disabled: `{', '.join(no_mon_tunnels)}`.")
        f9_cmds: list[str] = []
        for prof in sorted(weak_ipsec_profs)[:6]:
            f9_cmds.extend([
                f"delete network ipsec crypto-profiles ipsec-crypto-profiles {_q(prof)} esp",
                f"set network ipsec crypto-profiles ipsec-crypto-profiles {_q(prof)} esp encryption aes-256-cbc authentication sha-256",
                f"set network ipsec crypto-profiles ipsec-crypto-profiles {_q(prof)} dh-group group14",
            ])
        for prof in sorted(weak_ike_profs)[:6]:
            f9_cmds.extend([
                f"delete network ike crypto-profiles ike-crypto-profiles {_q(prof)} encryption",
                f"delete network ike crypto-profiles ike-crypto-profiles {_q(prof)} hash",
                f"delete network ike crypto-profiles ike-crypto-profiles {_q(prof)} dh-group",
                f"set network ike crypto-profiles ike-crypto-profiles {_q(prof)} encryption aes-256-cbc",
                f"set network ike crypto-profiles ike-crypto-profiles {_q(prof)} hash sha-256",
                f"set network ike crypto-profiles ike-crypto-profiles {_q(prof)} dh-group group14",
            ])
        for gname in list(dict.fromkeys(ike_gws_no_dpd))[:6]:
            f9_cmds.append(f"set network ike gateway {_q(gname)} protocol ikev2 dpd enable yes")
        for tname in no_mon_tunnels[:6]:
            f9_cmds.append(f"set network tunnel ipsec {_q(tname)} tunnel-monitor enable yes")
        if f9_cmds:
            f9_cmds.append("commit")
        add_finding(
            "High",
            "Deprecated IPSec/IKE Cryptography (`DH Group 2` / `3DES` / `SHA-1`) & Missing Tunnel Monitoring",
            [f"IKE / IPSec (line {sec_lines.get('<ike', '?')})"],
            ev,
            "1024-bit DH Group 2, 3DES, and SHA-1 are cryptographically weak against modern nation-state and GPU-accelerated attacks; disabled tunnel monitoring delays failover on dead VPN paths.",
            [
                "Upgrade active IKE/IPSec crypto profiles to DH Group 14/19/20, AES-256-GCM/CBC, and SHA-256/384.",
                "Enable IKEv2 DPD and IPSec Tunnel Monitor on all active site-to-site tunnels.",
            ],
            commands=f9_cmds,
            diagnostics=[
                "show vpn ike-sa",
                "show vpn ipsec-sa",
                "show config running xpath network/ike",
                "show config running xpath network/tunnel",
            ],
        )

    # 10. NTP & Dynamic Update Schedule Gaps
    if not ntp_pri or any(x in ("weekly", "none") for x in upd_threats + upd_av) or "daily" in upd_threats or not upd_wf:
        ev = []
        if not ntp_pri:
            ev.append("**No NTP servers configured** (`<ntp-servers>` missing).")
        elif not ntp_pri_auth or "none" in ntp_pri_auth:
            ev.append(f"NTP uses unauthenticated public pools (`{ntp_pri}` / `{ntp_sec}`).")
        if upd_threats:
            ev.append(f"Threat updates set to `{upd_threats}` (best practice: every 30–60 mins).")
        else:
            ev.append("No Threat update schedule configured.")
        if upd_av:
            ev.append(f"Antivirus updates set to `{upd_av}` (best practice: hourly).")
        if not upd_wf:
            ev.append("No WildFire update schedule configured.")
        f10_cmds: list[str] = []
        if not ntp_pri:
            f10_cmds.extend([
                "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <primary-ntp-ip>",
                "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address <secondary-ntp-ip>",
            ])
        elif not ntp_pri_auth or "none" in ntp_pri_auth:
            f10_cmds.append("set deviceconfig system ntp-servers primary-ntp-server authentication-type symmetric-key <ntp-key-id>")
        if not upd_threats or any(x in ("weekly", "daily", "none") for x in upd_threats):
            f10_cmds.append("set deviceconfig system update-schedule threats recurring every-30-min")
        if not upd_av or any(x in ("weekly", "daily", "none") for x in upd_av):
            f10_cmds.append("set deviceconfig system update-schedule anti-virus recurring hourly")
        if not upd_wf:
            f10_cmds.append("set deviceconfig system update-schedule wildfire recurring every-15-min")
        if f10_cmds:
            f10_cmds.append("commit")
        add_finding(
            "High" if (not ntp_pri or "weekly" in upd_threats + upd_av) else "Medium",
            "Time Synchronization (NTP) & Threat/AV Signature Update Cadence Gaps",
            [f"System / Update Schedule (line {sec_lines.get('<update-schedule', '?')})"],
            ev,
            "Missing NTP causes clock drift that breaks TLS/IPSec validation and corrupts SIEM log timelines. Weekly or daily threat/AV schedules delay protection against newly released zero-day and CVE signatures.",
            [
                "Configure redundant (preferably internal/authenticated) NTP servers.",
                "Set Threat/Apps updates to **every 30 minutes**, Antivirus to **hourly**, and WildFire to **every 1–15 minutes**.",
            ],
            commands=f10_cmds,
            diagnostics=[
                "show config running xpath deviceconfig/system/ntp-servers",
                "show config running xpath deviceconfig/system/update-schedule",
                "show jobs all",
            ],
        )

    # 11. High Availability Resilience Gaps
    if not ha_enabled or ha_preemptive or not ha_has_backup or (ha_enabled and not ha1_enc):
        ev = []
        if not ha_enabled:
            ev.append("High Availability (HA) is **disabled** (Single Point of Failure).")
        else:
            if ha_preemptive:
                ev.append("HA `preemptive` is enabled (`yes`), risking repeated failover flapping.")
            if not ha_has_backup:
                ev.append("No `ha1-backup` or `ha2-backup` interfaces configured.")
            if not ha1_enc:
                ev.append("HA1 control link encryption is not enabled.")
            if not ha_hb_backup:
                ev.append("HA `heartbeat-backup` is disabled.")
            for label, ip in (("HA1", ha1_ip), ("HA2", ha2_ip)):
                if ip and _is_public_ipv4(ip):
                    ev.append(f"{label} interface uses public IPv4 space (`{ip}`) instead of RFC 1918/6598 private addressing.")
        f11_cmds: list[str] = []
        if not ha_enabled:
            f11_cmds.append("set deviceconfig high-availability enable yes")
            if ha_mode in ("Active/Passive", "Active/Active"):
                f11_cmds.append(f"set deviceconfig high-availability group mode {'active-passive' if 'Passive' in ha_mode else 'active-active'}")
        else:
            if ha_preemptive:
                f11_cmds.append("set deviceconfig high-availability group election-option preemptive no")
            if not ha_has_backup:
                f11_cmds.append("set deviceconfig high-availability interface ha1-backup <backup-interface>")
            if not ha1_enc:
                f11_cmds.append("set deviceconfig high-availability interface ha1 encryption enabled yes")
            if not ha_hb_backup:
                f11_cmds.append("set deviceconfig high-availability group election-option heartbeat-backup yes")
            for label, ip in (("ha1", ha1_ip), ("ha2", ha2_ip)):
                if ip and _is_public_ipv4(ip):
                    f11_cmds.append(f"set deviceconfig high-availability interface {label} ip-address <rfc1918-ip>")
        if f11_cmds:
            f11_cmds.append("commit")
        add_finding(
            "High" if ha_enabled else "Medium",
            "High Availability (HA) Resilience & Addressing Weaknesses" if ha_enabled else "Single Point of Failure (High Availability Disabled)",
            [f"High Availability (line {sec_lines.get('<high-availability', '?')})"],
            ev,
            "Missing HA leaves the perimeter as a single point of failure; when enabled without backup links, encryption, or non-preemptive election, a single cable/unit fault can cause flapping or split-brain.",
            [
                "Disable `preemptive` failover unless specifically required, enable HA1 encryption and `heartbeat-backup`, and configure `ha1-backup` (e.g., over MGT).",
                "Use dedicated RFC 1918/6598 private subnets on HA1/HA2 links rather than public IP ranges (`1.1.1.1`/`2.2.2.1`).",
            ],
            commands=f11_cmds,
            diagnostics=[
                "show high-availability state",
                "show config running xpath deviceconfig/high-availability",
                "show interface all | match ha",
            ],
        )

    # 12. Security Profile Gaps (WildFire, URL Credential Enforcement, Risky Whitelists)
    pg_missing_wf = [pg_n for pg_n, pg_d in profile_groups.items() if "wildfire-analysis" not in pg_d]
    ce_disabled_urls = [u_n for u_n, u_d in url_profiles.items() if u_d["credential_enforcement_disabled"]]
    risky_whitelisted = []
    risky_cat_hits: list[tuple[str, list[str]]] = []
    for cat_n, entries in custom_url_cats.items():
        hits = [u for u in entries if any(bad in u.lower() for bad in RISKY_ALLOW_APPS_OR_CATS)]
        if hits:
            risky_whitelisted.append(f"`{cat_n}` whitelists `{hits}`")
            risky_cat_hits.append((cat_n, hits))

    if pg_missing_wf or ce_disabled_urls or risky_whitelisted:
        ev = []
        if pg_missing_wf:
            ev.append(f"Profile group(s) omit `wildfire-analysis`: `{', '.join(pg_missing_wf)}`.")
        if ce_disabled_urls:
            ev.append(f"**{len(ce_disabled_urls)} URL Filtering profile(s)** have `credential-enforcement` disabled.")
        ev.extend(risky_whitelisted)
        add_finding(
            "Medium",
            "Security Profile Gaps (Missing WildFire, Disabled Credential Protection, Risky URL Lists)",
            [f"Profiles / Profile Groups (line {sec_lines.get('<profiles', '?')})"],
            ev,
            "Disabled URL credential-enforcement fails to block corporate password submission on phishing sites; missing WildFire skips zero-day malware analysis; risky whitelists expose general users to offensive/piracy domains.",
            [
                "Enable URL `credential-enforcement` (`ip-user` or `domain-credential-filter`) across all user URL profiles.",
                "Include WildFire Analysis in all Security Profile Groups and remove offensive/activation domains from general corporate allowlists.",
            ],
            commands=(
                [
                    _vsys_set("profile-group", pg_n, "wildfire-analysis", "<wildfire-analysis-profile>")
                    for pg_n in pg_missing_wf[:10]
                ]
                + [
                    _vsys_set("profiles", "url-filtering", u_n, "credential-enforcement", "ip-user")
                    for u_n in ce_disabled_urls[:10]
                ]
                + [
                    f"delete {_obj_path('vsys', 'profiles custom-url-category', cat_n, 'list', url)}"
                    for cat_n, hits in risky_cat_hits[:5]
                    for url in hits[:5]
                ]
                + (["commit"] if (pg_missing_wf or ce_disabled_urls or risky_cat_hits) else [])
            ),
            diagnostics=[
                "show config running xpath *//profile-group",
                "show config running xpath *//profiles/url-filtering",
                "show config running xpath *//profiles/custom-url-category",
            ],
        )

    # 13. Management Interface, Password Policy & Public DNS Hardening
    mgmt_issues = []
    if not mgmt_permitted:
        mgmt_issues.append("MGT interface has no `<permitted-ip>` restriction.")
    if mgmt_ip and mgmt_gw and mgmt_ip == mgmt_gw:
        mgmt_issues.append(f"MGT `default-gateway` (`{mgmt_gw}`) is self-referential (equals MGT IP `{mgmt_ip}`).")
    elif mgmt_gw and any(mgmt_gw in (ip.split("/")[0] for ip in i["ips"]) for i in interfaces):
        mgmt_issues.append(f"MGT `default-gateway` (`{mgmt_gw}`) points to a dataplane interface IP on the same firewall.")
    if open_lan_mgmt:
        mgmt_issues.append(f"Internal management profiles allow admin access from any IP: {'; '.join(open_lan_mgmt)}.")
    if pc_enabled != "yes" or pc_min_len < 12 or not all([pc_upper, pc_lower, pc_num, pc_spec]) or not pc_expiry:
        mgmt_issues.append(f"Password complexity (`enabled={pc_enabled}`, `min-length={pc_min_len}`, `expiry={pc_expiry or 'None'}`) does not meet 12-char + 4-class + rotation baseline.")
    if not admin_lockout_attempts:
        mgmt_issues.append("Admin login brute-force lockout (`admin-lockout`) is not configured.")
    if not mgmt_tls_prof:
        mgmt_issues.append("Management web UI does not bind a hardened custom `<ssl-tls-service-profile>`.")
    if ack_banner == "no":
        mgmt_issues.append("`<ack-login-banner>` is disabled (`no`).")
    if dns_pri in ("8.8.8.8", "4.2.2.2", "1.1.1.1") or dns_sec in ("8.8.8.8", "4.2.2.2", "1.1.1.1"):
        mgmt_issues.append(f"System DNS uses public resolver(s) (`{dns_pri}` / `{dns_sec}`).")

    if mgmt_issues:
        f13_cmds: list[str] = []
        if not mgmt_permitted:
            f13_cmds.append("set deviceconfig system permitted-ip <entry-name> <mgmt-allowlist-ip>")
        if (mgmt_ip and mgmt_gw and mgmt_ip == mgmt_gw) or (mgmt_gw and any(mgmt_gw in (ip.split("/")[0] for ip in i["ips"]) for i in interfaces)):
            f13_cmds.append("set deviceconfig system default-gateway <upstream-gateway-ip>")
        if open_lan_mgmt:
            done_mp: set[str] = set()
            for intf in interfaces:
                mp_name = intf.get("mgmt_profile")
                if not mp_name or mp_name not in mgmt_profiles or mp_name in done_mp:
                    continue
                mp = mgmt_profiles[mp_name]
                zname = intf_to_zone.get(intf["name"], "")
                risky = [s for s in mp["services"] if s in ("http", "https", "ssh", "telnet", "snmp")]
                if risky and not mp["permitted_ips"] and zname not in wan_zones:
                    done_mp.add(mp_name)
                    f13_cmds.append(f"set network profiles interface-management-profile {_q(mp_name)} permitted-ip <allowlist-entry> <mgmt-host-ip>")
        if pc_enabled != "yes" or pc_min_len < 12 or not all([pc_upper, pc_lower, pc_num, pc_spec]) or not pc_expiry:
            f13_cmds.extend([
                "set mgt-config password-complexity enabled yes",
                "set mgt-config password-complexity minimum-length 12",
                "set mgt-config password-complexity minimum-uppercase-letters 1",
                "set mgt-config password-complexity minimum-lowercase-letters 1",
                "set mgt-config password-complexity minimum-numeric-letters 1",
                "set mgt-config password-complexity minimum-special-characters 1",
                "set mgt-config password-complexity password-change expiration-period 90",
            ])
        if not admin_lockout_attempts:
            f13_cmds.append("set deviceconfig setting management admin-lockout failed-attempts 5 lockout-time 15")
        if not mgmt_tls_prof:
            f13_cmds.append("set deviceconfig system ssl-tls-service-profile <ssl-tls-service-profile>")
        if ack_banner == "no":
            f13_cmds.append("set deviceconfig system ack-login-banner yes")
        if dns_pri in ("8.8.8.8", "4.2.2.2", "1.1.1.1") or dns_sec in ("8.8.8.8", "4.2.2.2", "1.1.1.1"):
            f13_cmds.extend([
                "set deviceconfig system dns-setting servers primary <internal-dns-ip>",
                "set deviceconfig system dns-setting servers secondary <internal-dns-ip>",
            ])
        if f13_cmds:
            f13_cmds.append("commit")
        add_finding(
            "Medium",
            "Management Plane Hardening, Password Policy & Public DNS Weaknesses",
            [f"System / MGT Config (line {sec_lines.get('<mgt-config', '?')})"],
            mgmt_issues,
            "Unrestricted internal management interfaces, weak password rotation/complexity, or reliance on public DNS resolvers widen the administrative attack surface and risk leaking internal DNS queries.",
            [
                "Configure explicit `<permitted-ip>` allowlists on both the MGT interface and internal interface management profiles.",
                "Enforce >=12-character password complexity across all 4 character classes with 60–90 day rotation and admin lockout.",
                "Bind an explicit TLS 1.2/1.3 `ssl-tls-service-profile` to management and use internal enterprise DNS resolvers.",
            ],
            commands=f13_cmds,
            diagnostics=[
                "show config running xpath mgt-config",
                "show config running xpath deviceconfig/system",
                "show admins all",
                "show user all",
            ],
        )

    # 14. Network Addressing, Routing, BGP & DHCP Anomalies
    net_issues = []
    f14_cmds: list[str] = []
    for intf in interfaces:
        zname = intf_to_zone.get(intf["name"], "")
        if zname and zname not in wan_zones:
            for ip in intf["ips"]:
                if _is_public_ipv4(ip):
                    net_issues.append(f"Internal/non-WAN interface `{intf['name']}` (zone `{zname}`) uses **public IP space** `{ip}`.")
                    f14_cmds.append(f"set network interface <interface-type> {_q(intf['name'])} layer3 ip <rfc1918-ip-object>")
    for aname, aval in addrs.items():
        ip_val = aval.get("ip-netmask", "")
        if ip_val and _has_host_bits_set(ip_val):
            net_issues.append(f"Address object `{aname}` has host bits set in CIDR (`{ip_val}`).")
            try:
                net = ipaddress.ip_network(ip_val, strict=False)
                fixed = f"{net.network_address}/{net.prefixlen}"
                f14_cmds.append("set " + _obj_path(obj_scope.get(("address", aname), "vsys"), "address", aname, "ip-netmask", fixed))
            except ValueError:
                pass
        if re.match(r"^92\.168\.\d+\.\d+", aname) or re.match(r"^92\.168\.\d+\.\d+", ip_val):
            net_issues.append(f"Suspicious typo address `{aname}` (`{ip_val}`)—likely meant `192.168.x.x`.")
            if ip_val:
                fixed_val = "192.168" + ip_val[len("92.168"):]
                try:
                    net = ipaddress.ip_network(fixed_val, strict=False)
                    fixed_val = f"{net.network_address}/{net.prefixlen}"
                except ValueError:
                    pass
                f14_cmds.append("set " + _obj_path(obj_scope.get(("address", aname), "vsys"), "address", aname, "ip-netmask", fixed_val))
    for dh in dhcp_entries:
        if dh["unlimited_lease"]:
            net_issues.append(f"DHCP on `{dh['interface']}` uses `<unlimited/>` lease time.")
            f14_cmds.extend([
                f"delete network dhcp interface {_q(dh['interface'])} server option lease unlimited",
                f"set network dhcp interface {_q(dh['interface'])} server option lease value <hours>",
            ])
        if not dh["pools"]:
            net_issues.append(f"DHCP server entry on `{dh['interface']}` has an empty IP pool.")
            f14_cmds.append(f"set network dhcp interface {_q(dh['interface'])} server ip-pool <pool-name>")
    if bgp_enabled and bgp_peers_no_auth:
        peer_list = ", ".join(f"{p['peer']} ({p['ip']})" for p in bgp_peers_no_auth)
        net_issues.append(f"eBGP peer(s) lack authentication (`auth-profile`): {peer_list}.")
        for p in bgp_peers_no_auth[:6]:
            if p["vr"] and p["pg"]:
                f14_cmds.append(f"set network virtual-router {_q(p['vr'])} protocol bgp peer-group {_q(p['pg'])} peer {_q(p['peer'])} auth-profile <bgp-auth-profile>")
            elif p["vr"]:
                f14_cmds.append(f"set network virtual-router {_q(p['vr'])} protocol bgp peer {_q(p['peer'])} auth-profile <bgp-auth-profile>")
    if f14_cmds:
        f14_cmds.append("commit")

    if net_issues:
        add_finding(
            "Medium",
            "IP Addressing, Host-Bit CIDRs, BGP Authentication & DHCP Anomalies",
            [f"Interfaces / Virtual Router / DHCP (line {sec_lines.get('<virtual-router', '?')})"],
            net_issues[:10],
            "Using public IP ranges internally causes routing conflicts with real Internet prefixes; unauthenticated BGP sessions risk route injection; unlimited or empty DHCP scopes degrade IPAM hygiene.",
            [
                "Migrate any non-WAN public IP ranges (e.g., `172.168.1.0/24`) to valid RFC 1918 subnets and fix typo IPs / host-bit CIDRs.",
                "Configure BGP MD5/TCP-AO peer authentication and bounded DHCP lease timeouts.",
            ],
            commands=f14_cmds[:40],
            diagnostics=[
                "show config running xpath network/interface",
                "show config running xpath *//address",
                "show config running xpath network/dhcp",
                "show config running xpath *//virtual-router",
                "show routing route",
            ],
        )

    # 15. Policy & Object Bloat (Unused Objects, Empty Zones/Groups, Disabled Rules)
    pct_unused_addr = round(100 * len(unused_addrs) / max(1, len(addrs)), 1)
    pct_unused_grp = round(100 * len(unused_agrps) / max(1, len(agrps)), 1)
    pct_unused_svc = round(100 * len(unused_svcs) / max(1, len(svcs)), 1)
    empty_zones = [z["name"] for z in zones if not z["interfaces"]]
    empty_vpn_groups = [g for g, mems in local_vpn_groups if not mems]
    disabled_rules = [r["name"] for r in sec_rules if r["disabled"]]
    no_desc_count = sum(1 for r in sec_rules if not r["description"])

    if unused_addrs or unused_agrps or unused_svcs or empty_zones or disabled_rules:
        ev = [
            f"Unused Address Objects: **{len(unused_addrs)} of {len(addrs)} ({pct_unused_addr}%)**.",
            f"Unused Address Groups: **{len(unused_agrps)} of {len(agrps)} ({pct_unused_grp}%)**.",
            f"Unused Custom Services: **{len(unused_svcs)} of {len(svcs)} ({pct_unused_svc}%)**.",
        ]
        if empty_zones:
            ev.append(f"Empty/unused security zones ({len(empty_zones)}): `{', '.join(empty_zones)}`.")
        if empty_vpn_groups:
            ev.append(f"Empty local VPN user-groups ({len(empty_vpn_groups)}): `{', '.join(empty_vpn_groups)}`.")
        if disabled_rules:
            ev.append(f"Disabled security rules: `{', '.join(disabled_rules)}`.")
        f15_cmds: list[str] = []
        _builtin = {"any", "application-default"}
        for a in [x for x in unused_addrs if x.lower() not in _builtin][:15]:
            f15_cmds.append("delete " + _obj_path(obj_scope.get(("address", a), "vsys"), "address", a))
        for g in [x for x in unused_agrps if x.lower() not in _builtin][:15]:
            f15_cmds.append("delete " + _obj_path(obj_scope.get(("address-group", g), "vsys"), "address-group", g))
        for sname in [x for x in unused_svcs if x.lower() not in _builtin][:15]:
            f15_cmds.append("delete " + _obj_path(obj_scope.get(("service", sname), "vsys"), "service", sname))
        for zn in empty_zones[:10]:
            f15_cmds.append(f"delete vsys {vsys_name} zone {_q(zn)}")
        for gname in empty_vpn_groups[:10]:
            f15_cmds.append(f"delete shared local-user-database user-group {_q(gname)}")
        for r in [x for x in sec_rules if x["disabled"]][:15]:
            f15_cmds.append("delete " + _rule_xpath(r["scope"], r["name"]))
        if f15_cmds:
            f15_cmds.append("commit")
        add_finding(
            "Low",
            f"Configuration Bloat ({pct_unused_addr}% Unused Addresses, Empty Zones & Stale Objects)",
            [f"Addresses / Services / Zones (line {sec_lines.get('<zone', '?')})"],
            ev,
            "Large numbers of orphaned objects, empty zones, and disabled rules increase policy review complexity and risk accidental object reuse.",
            [
                "Prune unused address objects, address groups, services, unused certificates, and empty zones/user-groups.",
                "Remove permanently disabled rules after confirming retirement.",
            ],
            commands=f15_cmds,
            diagnostics=[
                "show config running xpath *//address",
                "show config running xpath *//address-group",
                "show config running xpath *//service",
                "show config running xpath *//zone",
            ],
        )

    # 16. Missing Rule Descriptions
    if sec_rules and no_desc_count > len(sec_rules) * 0.4:
        add_finding(
            "Low",
            f"Missing Policy Documentation ({no_desc_count} of {len(sec_rules)} Rules Lack Descriptions)",
            [f"Security Rules (line {sec_lines.get('<security', '?')})"],
            [f"**{no_desc_count} of {len(sec_rules)}** security rules have empty `<description>` fields."],
            "Undocumented firewall rules make audit traceability, ownership verification, and rule lifecycle retirement difficult.",
            ["Populate `<description>` on all rules with business owner, purpose, and change ticket reference."],
            commands=(
                [
                    _rule_set(r["scope"], "security", r["name"], "description", "<owner-purpose-ticket>")
                    for r in sec_rules if not r["description"]
                ][:20]
                + (["commit"] if any(not r["description"] for r in sec_rules) else [])
            ),
            diagnostics=[
                "show config running xpath *//rulebase/security/rules",
            ],
        )

    # Set verdicts on remaining rules
    for r in sec_rules:
        if r["verdict"] != "OK":
            continue
        if r["disabled"]:
            r["verdict"] = "Disabled"
        elif r["action"] == "deny":
            r["verdict"] = "Explicit Deny" if r["log_setting"] else "Deny (Unlogged)"
        elif not r["has_profiles"] and not r["log_setting"]:
            r["verdict"] = "High: No Profiles & Unlogged"
        elif not r["has_profiles"]:
            r["verdict"] = "High: No Security Profiles"
        elif not r["log_setting"]:
            r["verdict"] = "Medium: Unlogged"
        elif "any" in r["app"] and "any" in r["svc"]:
            r["verdict"] = "Medium: Any App/Svc"
        else:
            r["verdict"] = "Pass / Monitored"

    sev_counts = {
        "Critical": sum(1 for f in findings if f.severity == "Critical"),
        "High": sum(1 for f in findings if f.severity == "High"),
        "Medium": sum(1 for f in findings if f.severity == "Medium"),
        "Low": sum(1 for f in findings if f.severity == "Low"),
    }

    return {
        "filename": filename,
        "audit_date": now.strftime("%B %d, %Y"),
        "total_lines": len(lines),
        "hostname": hostname,
        "panos_version": panos_version,
        "detail_version": detail_version,
        "template_name": template_name,
        "panorama_server": panorama_srv,
        "system": {
            "mgmt_ip": mgmt_ip,
            "mgmt_mask": mgmt_mask,
            "mgmt_gw": mgmt_gw,
            "mgmt_permitted": mgmt_permitted,
            "mgmt_tls_profile": mgmt_tls_prof,
            "timezone": timezone_str,
            "disable_http": disable_http,
            "disable_telnet": disable_telnet,
            "ssh_profile": ssh_profile,
            "dns_pri": dns_pri,
            "dns_sec": dns_sec,
            "ntp_pri": ntp_pri,
            "ntp_sec": ntp_sec,
            "upd_threats": upd_threats,
            "upd_av": upd_av,
            "upd_wf": upd_wf,
            "idle_timeout": idle_timeout,
            "admin_lockout": f"{admin_lockout_attempts} attempts / {admin_lockout_time}m" if admin_lockout_attempts else "Disabled",
            "password_complexity": f"enabled={pc_enabled}, min={pc_min_len}, expiry={pc_expiry or 'None'}",
            "snmp_v2c": bool(snmp_v2c),
            "snmp_v3_users": snmp_v3_users,
            "ack_banner": ack_banner,
            "has_banner": bool(login_banner),
        },
        "ha": {
            "enabled": ha_enabled,
            "mode": ha_mode,
            "preemptive": ha_preemptive,
            "heartbeat_backup": ha_hb_backup,
            "has_backup_links": ha_has_backup,
            "ha1_enc": ha1_enc,
            "ha1": f"{ha1_port} ({ha1_ip})" if ha1_port else None,
            "ha2": f"{ha2_port} ({ha2_ip})" if ha2_port else None,
        },
        "counts": {
            "admin_users": len(admin_users),
            "local_vpn_users": len(local_vpn_users),
            "certs": len(certs),
            "expired_certs": len(expired_certs),
            "zones": len(zones),
            "interfaces": len(interfaces),
            "ike_gws": len(ike_gws),
            "ipsec_tunnels": len(ipsec_tunnels),
            "gp_portals": len(gp_portals),
            "gp_gateways": len(gp_gateways),
            "sec_rules": len(sec_rules),
            "nat_rules": len(nat_rules),
            "pbf_rules": len(pbf_rules),
            "sdwan_rules": len(sdwan_rules),
            "dos_rules": len(dos_rules),
            "decryption_rules": len(decryption_rules),
            "addrs": len(addrs),
            "unused_addrs": len(unused_addrs),
            "unused_addrs_pct": pct_unused_addr,
            "addr_groups": len(agrps),
            "unused_addr_groups": len(unused_agrps),
            "services": len(svcs),
            "unused_services": len(unused_svcs),
        },
        "zones": zones,
        "interfaces": interfaces,
        "intf_to_zone": intf_to_zone,
        "certs": certs,
        "gp_portals": gp_portals,
        "gp_gateways": gp_gateways,
        "ipsec_tunnels": ipsec_tunnels,
        "sec_rules": sec_rules,
        "nat_rules": nat_rules,
        "pbf_count": len(pbf_rules),
        "sdwan_count": len(sdwan_rules),
        "dos_count": len(dos_rules),
        "ssl_decrypt": {
            "trust_cert": fwd_trust_cert,
            "untrust_cert": fwd_untrust_cert,
            "trusted_cas": trusted_root_cas,
        },
        "severity_counts": sev_counts,
        "findings": [
            {
                "fid": f.fid,
                "severity": f.severity,
                "title": f.title,
                "locations": f.locations,
                "evidence": f.evidence,
                "impact": f.impact,
                "remediation": f.remediation,
                "commands": f.commands,
                "diagnostics": f.diagnostics,
            }
            for f in findings
        ],
    }
