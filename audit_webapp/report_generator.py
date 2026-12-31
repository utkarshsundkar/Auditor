"""Structured Markdown, offline SVG-rich HTML, and PDF report generator."""

from __future__ import annotations

import html
import math
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val))


def _md_inline_to_html(text: str) -> str:
    """Convert simple markdown bold/code spans safely to HTML."""
    s = _esc(text)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s


def _build_donut_svg(sev: dict[str, int]) -> str:
    """Generate an exact inline SVG donut chart for severity distribution."""
    slices = [
        ("Critical", sev.get("Critical", 0), "#dc2626"),
        ("High", sev.get("High", 0), "#ea580c"),
        ("Medium", sev.get("Medium", 0), "#d97706"),
        ("Low / Hygiene", sev.get("Low", 0), "#2563eb"),
    ]
    total = sum(v for _, v, _ in slices)
    if total == 0:
        return '<div class="diagram-card"><div class="diagram-title">No Findings Detected</div></div>'

    cx, cy, r = 120.0, 120.0, 96.0
    angle = -90.0
    paths: list[str] = []
    for label, val, color in slices:
        if val <= 0:
            continue
        sweep = 360.0 * (val / total)
        if sweep >= 359.99:
            paths.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}" stroke="#ffffff" stroke-width="2"/>')
        else:
            a1 = math.radians(angle)
            a2 = math.radians(angle + sweep)
            x1 = cx + r * math.cos(a1)
            y1 = cy + r * math.sin(a1)
            x2 = cx + r * math.cos(a2)
            y2 = cy + r * math.sin(a2)
            large = 1 if sweep > 180 else 0
            d = f"M {cx:.2f},{cy:.2f} L {x1:.2f},{y1:.2f} A {r:.2f},{r:.2f} 0 {large},1 {x2:.2f},{y2:.2f} Z"
            paths.append(f'<path d="{d}" fill="{color}" stroke="#ffffff" stroke-width="2"/>')
        angle += sweep

    legend_rows = []
    for label, val, color in slices:
        pct = round(100.0 * val / total, 1)
        legend_rows.append(
            f'<div class="leg-item"><span class="dot" style="background:{color}"></span>'
            f"<strong>{_esc(label)}:</strong> {val} ({pct}%)</div>"
        )

    return f"""
<div class="diagram-card">
  <div class="diagram-title">Security Findings by Severity ({total} Total)</div>
  <div class="pie-wrap">
    <svg viewBox="0 0 240 240" width="205" height="205" xmlns="http://www.w3.org/2000/svg">
      {''.join(paths)}
      <circle cx="{cx}" cy="{cy}" r="45" fill="#ffffff"/>
      <text x="{cx}" y="{cy - 4}" text-anchor="middle" font-size="22" font-weight="700" fill="#0f172a">{total}</text>
      <text x="{cx}" y="{cy + 15}" text-anchor="middle" font-size="11" fill="#475569">Findings</text>
    </svg>
    <div class="pie-legend">
      {''.join(legend_rows)}
    </div>
  </div>
</div>"""


def _build_topology_svg(audit: dict[str, Any]) -> str:
    """Build a dynamic SVG topology diagram from the firewall's active zones and interfaces."""
    intf_map = {i["name"]: i for i in audit["interfaces"]}
    active_zones = [z for z in audit["zones"] if z["interfaces"]]
    if not active_zones:
        return ""

    left_zones = active_zones[: (len(active_zones) + 1) // 2]
    right_zones = active_zones[(len(active_zones) + 1) // 2 :]
    rows = max(len(left_zones), len(right_zones), 2)
    height = max(250, rows * 76 + 32)
    fw_y = height / 2 - 40

    def zone_style(z: dict[str, Any]) -> tuple[str, str, str]:
        zn = z["name"].lower()
        if any(k in zn for k in ("untrust", "wan", "internet")):
            return ("#fef2f2", "#dc2626", "#991b1b")
        if any(k in zn for k in ("trust", "lan")):
            return ("#eff6ff", "#2563eb", "#1e40af")
        if not z["zpp"]:
            return ("#fff7ed", "#ea580c", "#9a3412")
        return ("#f8fafc", "#64748b", "#334155")

    nodes_svg: list[str] = []
    lines_svg: list[str] = []

    def draw_side(zlist: list[dict[str, Any]], is_left: bool) -> None:
        x = 14 if is_left else 626
        w = 220
        for idx, z in enumerate(zlist):
            y = 18 + idx * 76
            fill, stroke, title_c = zone_style(z)
            zpp_lbl = z["zpp"] or "None"
            intfs_lbl = ", ".join(z["interfaces"][:3]) + (f" (+{len(z['interfaces'])-3})" if len(z["interfaces"]) > 3 else "")
            ips: list[str] = []
            for iname in z["interfaces"]:
                ips.extend(intf_map.get(iname, {}).get("ips", []))
            ip_lbl = ", ".join(ips[:2]) + (f" (+{len(ips)-2})" if len(ips) > 2 else "")
            if not ip_lbl:
                ip_lbl = "Unnumbered / Tunnel"

            lx1 = x + w if is_left else x
            lx2 = 355 if is_left else 505
            ly1 = y + 29
            ly2 = fw_y + 40
            lines_svg.append(f'<line x1="{lx1}" y1="{ly1}" x2="{lx2}" y2="{ly2}" stroke="#94a3b8" stroke-width="1.8"/>')

            nodes_svg.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="58" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
                f'<text x="{x + w/2}" y="{y + 19}" text-anchor="middle" fill="{title_c}" font-size="11" font-weight="700">{_esc(z["name"])} (ZPP: {_esc(zpp_lbl)})</text>'
                f'<text x="{x + w/2}" y="{y + 34}" text-anchor="middle" fill="#334155" font-size="9.5">{_esc(intfs_lbl)}</text>'
                f'<text x="{x + w/2}" y="{y + 48}" text-anchor="middle" fill="#475569" font-size="9">{_esc(ip_lbl)}</text>'
            )

    draw_side(left_zones, True)
    draw_side(right_zones, False)

    fw_box = (
        f'<rect x="355" y="{fw_y}" width="150" height="80" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="2"/>'
        f'<text x="430" y="{fw_y + 30}" text-anchor="middle" fill="#ffffff" font-size="13" font-weight="700">{_esc(audit["hostname"])}</text>'
        f'<text x="430" y="{fw_y + 48}" text-anchor="middle" fill="#93c5fd" font-size="10.5">PAN-OS {_esc(audit["panos_version"])}</text>'
        f'<text x="430" y="{fw_y + 64}" text-anchor="middle" fill="#cbd5e1" font-size="9.5">Rules: {audit["counts"]["sec_rules"]} | HA: {"On" if audit["ha"]["enabled"] else "Off"}</text>'
    )

    return f"""
<div class="diagram-card">
  <div class="diagram-title">{_esc(audit["hostname"])} Zone &amp; Interface Architecture</div>
  <svg viewBox="0 0 860 {height}" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: 'Segoe UI', Arial, sans-serif;">
    <g>{''.join(lines_svg)}</g>
    {fw_box}
    {''.join(nodes_svg)}
  </svg>
</div>"""


def render_markdown(audit: dict[str, Any]) -> str:
    """Render a full structured Markdown audit report."""
    s = audit["system"]
    ha = audit["ha"]
    c = audit["counts"]
    sev = audit["severity_counts"]
    lines: list[str] = [
        f"# Palo Alto Networks (`{audit['hostname']}`) Security & Configuration Audit Report",
        "",
        f"**Target Configuration**: `{audit['filename']}` ({audit['total_lines']:,} lines)  ",
        f"**Device Hostname**: `{audit['hostname']}` (Template: `{audit['template_name']}`)  ",
        f"**PAN-OS Version**: `{audit['panos_version']}`" + (f" (`{audit['detail_version']}`)" if audit["detail_version"] else "") + "  ",
        f"**Audit Date**: {audit['audit_date']}  ",
        f"**Scope**: {c['sec_rules']} Security Rules, {c['nat_rules']} NAT Rules, {c['pbf_rules']} PBF, {c['sdwan_rules']} SD-WAN, {c['dos_rules']} DoS, {c['zones']} Zones, {c['interfaces']} Interfaces, {c['addrs']} Address Objects",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"Findings breakdown: **{sev['Critical']} Critical**, **{sev['High']} High**, **{sev['Medium']} Medium**, **{sev['Low']} Low/Hygiene**.",
        "",
    ]

    crit_high = [f for f in audit["findings"] if f["severity"] in ("Critical", "High")][:4]
    if crit_high:
        lines.append("> [!CAUTION]")
        lines.append("> **Top Urgent Risks**:")
        for idx, f in enumerate(crit_high, 1):
            lines.append(f"> {idx}. **[{f['fid']}] {f['title']}**: {f['impact']}")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 2. Device Profile & System Posture",
        "",
        "| Parameter | Detected Value |",
        "| :--- | :--- |",
        f"| **Hostname / Template** | `{audit['hostname']}` / `{audit['template_name']}` |",
        f"| **Panorama Server** | `{audit['panorama_server'] or 'Standalone'}` |",
        f"| **Management IP / GW** | `{s['mgmt_ip'] or 'N/A'}` / `{s['mgmt_gw'] or 'N/A'}` (Permitted IPs: `{', '.join(s['mgmt_permitted']) or 'Unrestricted'}`) |",
        f"| **High Availability** | `{'Enabled (' + ha['mode'] + ', Preemptive=' + str(ha['preemptive']) + ')' if ha['enabled'] else 'Disabled'}` |",
        f"| **NTP / Timezone** | `{s['ntp_pri'] or 'None'}` / `{s['timezone'] or 'None'}` |",
        f"| **DNS Resolvers** | `{s['dns_pri'] or 'None'}` / `{s['dns_sec'] or 'None'}` |",
        f"| **Update Schedules** | Threats: `{s['upd_threats'] or 'None'}` | AV: `{s['upd_av'] or 'None'}` | WildFire: `{s['upd_wf'] or 'None'}` |",
        f"| **Password Complexity** | `{s['password_complexity']}` |",
        f"| **Admin Lockout / Idle** | `{s['admin_lockout']}` / `{s['idle_timeout'] or 'Default'} min` |",
        f"| **SSL Decryption Rules** | `{c['decryption_rules']}` (Trust CA: `{audit['ssl_decrypt']['trust_cert'] or 'None'}`, Untrust CA: `{audit['ssl_decrypt']['untrust_cert'] or 'None'}`) |",
        "",
        "---",
        "",
        "## 3. Detailed Security Findings",
        "",
    ])

    for sev_level in ("Critical", "High", "Medium", "Low"):
        group = [f for f in audit["findings"] if f["severity"] == sev_level]
        if not group:
            continue
        lines.append(f"### {sev_level} Findings ({len(group)})")
        lines.append("")
        for f in group:
            lines.append(f"#### [{f['fid']}] {f['title']}")
            lines.append(f"* **Location**: {', '.join(f['locations'])}")
            lines.append("* **Evidence**:")
            for ev in f["evidence"]:
                lines.append(f"  * {ev}")
            lines.append(f"* **Impact**: {f['impact']}")
            lines.append("* **Remediation**:")
            for rem in f["remediation"]:
                lines.append(f"  * {rem}")
            if f.get("commands"):
                lines.append("* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):")
                lines.append("  ```")
                lines.extend(f"  {c}" for c in f["commands"])
                lines.append("  ```")
            if f.get("diagnostics"):
                lines.append("* **Troubleshooting / Verification Commands** (operational mode):")
                lines.append("  ```")
                lines.extend(f"  {c}" for c in f["diagnostics"])
                lines.append("  ```")
            lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. Complete Security Rulebase Analysis Matrix",
        "",
        "| # | Rule Name | From -> To | Action | App / Service | Profiles | Log Profile | Audit Verdict |",
        "| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |",
    ])
    for r in audit["sec_rules"]:
        from_to = f"{','.join(r['from'])} -> {','.join(r['to'])}"
        app_svc = f"{','.join(r['app'][:3])}{'...' if len(r['app'])>3 else ''} / {','.join(r['svc'][:3])}{'...' if len(r['svc'])>3 else ''}"
        profs = ", ".join(r["profile_group"]) if r["profile_group"] else (", ".join(f"{k}:{','.join(v)}" for k, v in r["profiles_ind"].items()) or "None")
        lines.append(
            f"| {r['num']} | `{r['name']}` | `{from_to}` | {r['action']} | `{app_svc}` | `{profs}` | `{r['log_setting'] or 'None'}` | {r['verdict']} |"
        )
    return "\n".join(lines)


def render_html(audit: dict[str, Any]) -> str:
    """Render a publication-grade offline HTML report ready for browser preview and PDF export."""
    s = audit["system"]
    ha = audit["ha"]
    c = audit["counts"]
    sev = audit["severity_counts"]

    donut_svg = _build_donut_svg(sev)
    topo_svg = _build_topology_svg(audit)

    # Top urgent risks callout
    urgent = [f for f in audit["findings"] if f["severity"] in ("Critical", "High")][:4]
    urgent_html = ""
    if urgent:
        items = "".join(
            f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['impact'])}</li>"
            for f in urgent
        )
        urgent_html = f"""
        <div class="callout-caution">
          <div class="callout-title">CAUTION — Most Urgent Risks Requiring Immediate Attention</div>
          <ol>{items}</ol>
        </div>"""

    # System table rows
    sys_rows = [
        ("Hostname / Template", f"<code>{_esc(audit['hostname'])}</code> / <code>{_esc(audit['template_name'])}</code>", "Identifier"),
        ("Panorama Server", f"<code>{_esc(audit['panorama_server'] or 'Standalone')}</code>", "Central Management" if audit["panorama_server"] else "Standalone"),
        ("Management IP / Gateway", f"<code>{_esc(s['mgmt_ip'] or 'N/A')}</code> / <code>{_esc(s['mgmt_gw'] or 'N/A')}</code>", f"Permitted IPs: {_esc(', '.join(s['mgmt_permitted']) or 'Unrestricted')}"),
        ("Management Services", f"HTTP disabled: <code>{_esc(s['disable_http'])}</code>, Telnet disabled: <code>{_esc(s['disable_telnet'])}</code>, SSH Profile: <code>{_esc(s['ssh_profile'] or 'Default')}</code>", f"TLS Profile: {_esc(s['mgmt_tls_profile'] or 'Default')}"),
        ("Password Complexity & Lockout", f"<code>{_esc(s['password_complexity'])}</code>", f"Lockout: {_esc(s['admin_lockout'])} | Idle: {_esc(s['idle_timeout'] or 'Default')}m"),
        ("High Availability (HA)", f"<code>{'Enabled (' + ha['mode'] + ')' if ha['enabled'] else 'Disabled'}</code>", f"Preemptive={ha['preemptive']}, BackupLinks={ha['has_backup_links']}, HA1-Enc={ha['ha1_enc']}" if ha["enabled"] else "Single Point of Failure"),
        ("NTP / Timezone", f"<code>{_esc(s['ntp_pri'] or 'None')}</code> / <code>{_esc(s['ntp_sec'] or 'None')}</code>", f"Timezone: {_esc(s['timezone'] or 'None')}"),
        ("DNS Resolvers", f"<code>{_esc(s['dns_pri'] or 'None')}</code> / <code>{_esc(s['dns_sec'] or 'None')}</code>", "Public DNS in use" if any(d in ("8.8.8.8", "4.2.2.2", "1.1.1.1") for d in (s["dns_pri"], s["dns_sec"])) else "Internal DNS"),
        ("Dynamic Updates", f"Threats: <code>{_esc(', '.join(s['upd_threats']) or 'None')}</code> | AV: <code>{_esc(', '.join(s['upd_av']) or 'None')}</code>", f"WildFire: {_esc(', '.join(s['upd_wf']) or 'None')}"),
        ("SSL Decryption", f"<code>{c['decryption_rules']}</code> Decryption Rules", f"Trust CA: {_esc(audit['ssl_decrypt']['trust_cert'] or 'None')} | Untrust CA: {_esc(audit['ssl_decrypt']['untrust_cert'] or 'None')}"),
        ("Object Hygiene", f"Addresses: <code>{c['addrs']}</code> ({c['unused_addrs']} unused / {c['unused_addrs_pct']}%)", f"Groups unused: {c['unused_addr_groups']}/{c['addr_groups']} | Services unused: {c['unused_services']}/{c['services']}"),
    ]
    sys_table = "".join(
        f"<tr><td><strong>{_esc(k)}</strong></td><td>{v}</td><td>{_esc(n)}</td></tr>"
        for k, v, n in sys_rows
    )

    # Zones table
    intf_map = {i["name"]: i for i in audit["interfaces"]}
    zone_rows = []
    for z in audit["zones"]:
        ips = []
        for iname in z["interfaces"]:
            ips.extend(intf_map.get(iname, {}).get("ips", []))
        zpp = z["zpp"] or '<span class="sev sev-high">NONE</span>'
        zone_rows.append(
            f"<tr><td><code>{_esc(z['name'])}</code></td>"
            f"<td><code>{_esc(', '.join(z['interfaces']) or 'None (Empty)')}</code></td>"
            f"<td><code>{_esc(', '.join(ips) or '—')}</code></td>"
            f"<td>{zpp}</td>"
            f"<td>{'Yes' if z['user_id'] else 'No'}</td></tr>"
        )

    # Certificates table
    cert_rows = []
    for ct in audit["certs"]:
        if ct["expired"]:
            status_badge = f'<span class="sev sev-crit">EXPIRED ({abs(ct["days_left"])}d ago)</span>'
        elif ct["expiring_soon"]:
            status_badge = f'<span class="sev sev-high">Expiring ({ct["days_left"]}d)</span>'
        else:
            status_badge = '<span class="sev sev-ok">Valid</span>'
        cert_rows.append(
            f"<tr><td><code>{_esc(ct['name'])}</code></td><td>{_esc(ct['subject'])}</td><td>{_esc(ct['issuer'])}</td>"
            f"<td><code>{_esc(ct['not_valid_after'])}</code></td><td>{status_badge}</td></tr>"
        )
    cert_section = ""
    if cert_rows:
        cert_section = f"""
        <h3>3.2 Certificates Inventory ({len(cert_rows)})</h3>
        <table>
          <thead><tr><th>Name</th><th>Subject</th><th>Issuer</th><th>Expires (GMT)</th><th>Status</th></tr></thead>
          <tbody>{''.join(cert_rows)}</tbody>
        </table>"""

    # Findings HTML
    cis = audit.get("cis_benchmark") or {}
    cis_section = ""
    if cis.get("controls"):
        status_badge_map = {
            "PASS": '<span class="sev sev-ok">PASS</span>',
            "PARTIAL": '<span class="sev sev-med">PARTIAL</span>',
            "FAIL": '<span class="sev sev-crit">FAIL</span>',
            "N/A": '<span class="sev" style="background:#64748b;">N/A</span>',
        }
        cis_rows = "".join(
            f"<tr><td><code>{_esc(ctrl['id'])}</code><br/><small>{_esc(ctrl['level'])}</small></td>"
            f"<td>{_esc(ctrl['section'])}</td>"
            f"<td><strong>{_esc(ctrl['title'])}</strong><br/><small>{_md_inline_to_html(ctrl['expected'])}</small></td>"
            f"<td>{_md_inline_to_html(ctrl['observed'])}</td>"
            f"<td>{status_badge_map.get(ctrl['status'], _esc(ctrl['status']))}</td>"
            f"<td>{_md_inline_to_html(ctrl['remediation']) if ctrl['status'] != 'PASS' else 'Compliant'}</td></tr>"
            for ctrl in cis["controls"]
        )
        score_pct = cis.get("score_pct", 0)
        bar_color = "#16a34a" if score_pct >= 80 else ("#d97706" if score_pct >= 50 else "#dc2626")
        cis_section = f"""
  <h2>4. CIS Benchmark Comparison — {_esc(cis.get('benchmark_name', 'CIS Switch Baseline'))}</h2>
  <div class="diagram-card" style="padding:10px 14px;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:6px;">
      <div><strong>CIS Compliance Score:</strong> <span style="font-size:13pt;font-weight:700;color:{bar_color};">{score_pct}%</span></div>
      <div style="font-size:8.6pt;">
        <span class="sev sev-ok">PASS: {cis.get('passed', 0)}</span>
        <span class="sev sev-med">PARTIAL: {cis.get('partial', 0)}</span>
        <span class="sev sev-crit">FAIL: {cis.get('failed', 0)}</span>
        <span class="sev" style="background:#64748b;">N/A: {cis.get('not_applicable', 0)}</span>
      </div>
    </div>
    <div style="height:9px;background:#e2e8f0;border-radius:999px;overflow:hidden;">
      <div style="width:{score_pct}%;height:100%;background:{bar_color};"></div>
    </div>
  </div>
  <table>
    <thead><tr><th>Control</th><th>Section</th><th>CIS Benchmark Requirement</th><th>Observed Configuration</th><th>Status</th><th>Remediation</th></tr></thead>
    <tbody>{cis_rows}</tbody>
  </table>"""

    sev_badge_map = {
        "Critical": '<span class="sev sev-crit">CRITICAL</span>',
        "High": '<span class="sev sev-high">HIGH</span>',
        "Medium": '<span class="sev sev-med">MEDIUM</span>',
        "Low": '<span class="sev sev-low">LOW</span>',
    }
    findings_blocks = []
    for idx_sec, sev_level in enumerate(("Critical", "High", "Medium", "Low"), 5):
        group = [f for f in audit["findings"] if f["severity"] == sev_level]
        if not group:
            continue
        cards = []
        for f in group:
            ev_li = "".join(f"<li>{_md_inline_to_html(e)}</li>" for e in f["evidence"])
            rem_li = "".join(f"<li>{_md_inline_to_html(r)}</li>" for r in f["remediation"])
            cmd_html = ""
            if f.get("commands"):
                cmds_text = "\n".join(f["commands"])
                cmd_html += (
                    "<p><strong>Recommended PAN-OS Commands</strong> "
                    "<small>(configure mode — replace &lt;...&gt; placeholders)</small>:</p>"
                    f'<pre class="cmdblock">{_esc(cmds_text)}</pre>'
                )
            if f.get("diagnostics"):
                diag_text = "\n".join(f["diagnostics"])
                cmd_html += (
                    "<p><strong>Troubleshooting / Verification Commands</strong> "
                    "<small>(operational mode)</small>:</p>"
                    f'<pre class="cmdblock diag">{_esc(diag_text)}</pre>'
                )
            cards.append(f"""
            <div class="finding-card">
              <h3>{sev_badge_map[sev_level]} [{_esc(f['fid'])}] {_esc(f['title'])}</h3>
              <p class="loc"><strong>Location:</strong> {_esc(', '.join(f['locations']))}</p>
              <p><strong>Evidence:</strong></p>
              <ul>{ev_li}</ul>
              <p><strong>Impact:</strong> {_md_inline_to_html(f['impact'])}</p>
              <p><strong>Remediation:</strong></p>
              <ul>{rem_li}</ul>
              {cmd_html}
            </div>""")
        findings_blocks.append(f"<h2>{idx_sec}. {sev_level} Findings ({len(group)})</h2>" + "".join(cards))

    # Security Rulebase Table
    rule_rows = []
    for r in audit["sec_rules"]:
        lstr = f"L{r['lines'][0]}–{r['lines'][1]}" if r["lines"] else "—"
        from_to = f"{', '.join(r['from'])} → {', '.join(r['to'])}"
        src_dst = f"{'NOT ' if r['neg_src'] else ''}{', '.join(r['src'][:2])}{'...' if len(r['src'])>2 else ''} → {', '.join(r['dst'][:2])}{'...' if len(r['dst'])>2 else ''}"
        app_svc = f"{', '.join(r['app'][:2])}{'...' if len(r['app'])>2 else ''} / {', '.join(r['svc'][:2])}{'...' if len(r['svc'])>2 else ''}"
        profs = ", ".join(r["profile_group"]) if r["profile_group"] else (", ".join(f"{k}:{','.join(v)}" for k, v in r["profiles_ind"].items()) or "None")
        v = r["verdict"]
        if any(k in v for k in ("Shadowed", "Broken", "Bypassed")):
            v_html = f'<span class="sev sev-crit">{_esc(v)}</span>'
        elif "High" in v or "No Profiles" in v:
            v_html = f'<span class="sev sev-high">{_esc(v)}</span>'
        elif "Medium" in v or "Unlogged" in v:
            v_html = f'<span class="sev sev-med">{_esc(v)}</span>'
        else:
            v_html = _esc(v)
        rule_rows.append(
            f"<tr><td>{r['num']}<br/><small>{lstr}</small></td>"
            f"<td><code>{_esc(r['name'])}</code>{' <em>(disabled)</em>' if r['disabled'] else ''}</td>"
            f"<td><code>{_esc(from_to)}</code></td>"
            f"<td><strong>{_esc(r['action'].upper())}</strong></td>"
            f"<td><code>{_esc(src_dst)}</code></td>"
            f"<td><code>{_esc(app_svc)}</code></td>"
            f"<td><code>{_esc(profs)}</code></td>"
            f"<td><code>{_esc(r['log_setting'] or 'None')}</code></td>"
            f"<td>{v_html}</td></tr>"
        )

    # NAT Table
    nat_rows = []
    for n in audit["nat_rules"]:
        trans = f"DNAT → {n['dnat_addr']}:{n['dnat_port'] or 'orig'}" if n["type"] == "DNAT" else (f"SNAT → {n['snat_ip']}" if n["type"] == "SNAT" else "No-NAT")
        nat_rows.append(
            f"<tr><td>{n['num']}</td><td><code>{_esc(n['name'])}</code></td><td>{_esc(n['type'])}</td>"
            f"<td><code>{_esc(','.join(n['from']))} → {_esc(','.join(n['to']))}</code></td>"
            f"<td><code>{_esc(','.join(n['dst']))} ({_esc(n['service'])})</code></td>"
            f"<td><code>{_esc(trans)}</code></td></tr>"
        )
    nat_section = ""
    if nat_rows:
        nat_section = f"""
        <h2>9. NAT, PBF, SD-WAN &amp; DoS Summary</h2>
        <p><strong>Policy Counts:</strong> {c['nat_rules']} NAT Rules | {c['pbf_rules']} PBF Rules | {c['sdwan_rules']} SD-WAN Rules | {c['dos_rules']} DoS Rules</p>
        <table>
          <thead><tr><th>#</th><th>NAT Name</th><th>Type</th><th>From → To</th><th>Original Dst (Svc)</th><th>Translation</th></tr></thead>
          <tbody>{''.join(nat_rows)}</tbody>
        </table>"""

    # Prioritized Remediation Roadmap
    crit_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] == "Critical"]
    high_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] == "High"]
    med_low_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] in ("Medium", "Low")]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Audit Report — {_esc(audit['hostname'])}</title>
<style>
  @page {{
    size: A4;
    margin: 14mm 12mm 16mm 12mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
    @bottom-left {{
      content: "{_esc(audit['hostname'])} Security Audit Report — Confidential";
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    font-size: 9.3pt;
    line-height: 1.46;
    color: #1e293b;
    margin: 0;
    padding: 0;
  }}
  .cover-banner {{
    background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
    color: #ffffff;
    padding: 18px 22px;
    border-radius: 8px;
    margin-bottom: 14px;
  }}
  .cover-banner .eyebrow {{
    font-size: 8pt;
    text-transform: uppercase;
    letter-spacing: 1.4px;
    color: #93c5fd;
    font-weight: 600;
    margin-bottom: 4px;
  }}
  .cover-banner h1 {{
    margin: 0 0 6px 0;
    font-size: 17pt;
    color: #ffffff;
  }}
  .cover-banner .sub {{
    font-size: 9pt;
    color: #cbd5e1;
    margin: 0;
  }}
  h2 {{
    font-size: 12.5pt;
    color: #0f172a;
    border-bottom: 2px solid #cbd5e1;
    padding-bottom: 4px;
    margin: 16px 0 8px 0;
    page-break-after: avoid;
  }}
  h3 {{
    font-size: 10.2pt;
    color: #1e3a8a;
    margin: 10px 0 4px 0;
    page-break-after: avoid;
  }}
  p, ul, ol {{ margin: 4px 0 7px 0; }}
  li {{ margin-bottom: 2.5px; }}
  code {{
    font-family: Consolas, 'Courier New', monospace;
    font-size: 8.2pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1px 4px;
    border-radius: 3px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 7px 0 12px 0;
    font-size: 7.9pt;
  }}
  th {{
    background: #0f172a;
    color: #ffffff;
    font-weight: 600;
    text-align: left;
    padding: 5px 5px;
    border: 1px solid #1e293b;
  }}
  td {{
    padding: 4px 5px;
    border: 1px solid #cbd5e1;
    vertical-align: top;
    word-break: break-word;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  tr {{ page-break-inside: avoid; }}
  thead {{ display: table-header-group; }}
  .callout-caution {{
    background: #fef2f2;
    border: 1px solid #fecaca;
    border-left: 5px solid #dc2626;
    border-radius: 6px;
    padding: 10px 14px;
    margin: 10px 0 12px 0;
    page-break-inside: avoid;
  }}
  .callout-title {{
    color: #991b1b;
    font-weight: 700;
    font-size: 9.5pt;
    margin-bottom: 5px;
  }}
  .finding-card {{
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 8px 12px;
    margin-bottom: 9px;
    background: #ffffff;
    page-break-inside: avoid;
  }}
  .finding-card .loc {{ color: #475569; font-size: 8.6pt; }}
  .diagram-card {{
    border: 1px solid #e2e8f0;
    background: #ffffff;
    border-radius: 8px;
    padding: 10px 12px;
    margin: 8px 0 12px 0;
    page-break-inside: avoid;
  }}
  .diagram-title {{
    font-size: 9.5pt;
    font-weight: 700;
    color: #0f172a;
    margin-bottom: 6px;
    text-align: center;
  }}
  .pie-wrap {{
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 26px;
  }}
  .pie-legend {{
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 9pt;
  }}
  .leg-item {{ display: flex; align-items: center; gap: 8px; }}
  .dot {{ width: 11px; height: 11px; border-radius: 3px; display: inline-block; }}
  .sev {{
    display: inline-block;
    font-size: 6.8pt;
    font-weight: 700;
    padding: 1px 5px;
    border-radius: 3px;
    color: #ffffff;
    vertical-align: middle;
    margin-right: 3px;
  }}
  .sev-crit {{ background: #dc2626; }}
  .sev-high {{ background: #ea580c; }}
  .sev-med  {{ background: #d97706; }}
  .sev-low  {{ background: #2563eb; }}
  .sev-ok   {{ background: #16a34a; }}
  pre.cmdblock {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 7.8pt;
    line-height: 1.5;
    padding: 7px 10px;
    border-radius: 5px;
    margin: 5px 0 8px 0;
    white-space: pre-wrap;
    word-break: break-all;
    page-break-inside: avoid;
  }}
  pre.cmdblock.diag {{ background: #1e293b; color: #cbd5e1; }}
</style>
</head>
<body>
  <div class="cover-banner">
    <div class="eyebrow">Palo Alto Networks Firewall Security &amp; Configuration Audit</div>
    <h1>{_esc(audit['hostname'])} — Security Audit Report</h1>
    <p class="sub">File: {_esc(audit['filename'])} ({audit['total_lines']:,} lines) &nbsp;|&nbsp; PAN-OS {_esc(audit['panos_version'])} &nbsp;|&nbsp; Template: {_esc(audit['template_name'])} &nbsp;|&nbsp; Date: {_esc(audit['audit_date'])}</p>
  </div>

  <h2>1. Executive Summary</h2>
  {donut_svg}
  {urgent_html}

  <h2>2. Device Profile &amp; System Posture</h2>
  <table>
    <thead><tr><th>Parameter</th><th>Detected Configuration</th><th>Audit Notes</th></tr></thead>
    <tbody>{sys_table}</tbody>
  </table>

  <h2>3. Network Topology, Zones &amp; Certificates</h2>
  {topo_svg}
  <h3>3.1 Security Zones ({c['zones']})</h3>
  <table>
    <thead><tr><th>Zone</th><th>Interfaces</th><th>IP Addresses</th><th>Zone Protection Profile</th><th>User-ID</th></tr></thead>
    <tbody>{''.join(zone_rows)}</tbody>
  </table>
  {cert_section}

  {''.join(findings_blocks)}

  <h2>8. Complete Security Rulebase Analysis Matrix ({c['sec_rules']} Rules)</h2>
  <table>
    <thead>
      <tr><th>#</th><th>Rule Name</th><th>From → To</th><th>Action</th><th>Source → Dest</th><th>App / Service</th><th>Profiles</th><th>Log Profile</th><th>Audit Verdict</th></tr>
    </thead>
    <tbody>{''.join(rule_rows)}</tbody>
  </table>

  {nat_section}

  <h2>10. Prioritized Remediation Roadmap</h2>
  <h3>Phase 1: Immediate Actions (0–24 Hours)</h3>
  <ol>{''.join(crit_list) or '<li>No Critical items flagged.</li>'}</ol>
  <h3>Phase 2: Short-Term Hardening (1–7 Days)</h3>
  <ol>{''.join(high_list) or '<li>No High items flagged.</li>'}</ol>
  <h3>Phase 3: Architectural &amp; Hygiene Modernization (7–30 Days)</h3>
  <ol>{''.join(med_low_list) or '<li>No Medium/Low items flagged.</li>'}</ol>
</body>
</html>"""


def _build_switch_topology_svg(audit: dict[str, Any]) -> str:
    """Build an inline SVG summary diagram of the switch's L2/L3 port posture and control planes."""
    c = audit["counts"]
    s = audit["system"]
    nodes = [
        ("Access Ports", f"{c['access_ports']} active", f"BPDU Guard Def: {'Yes' if s['bpduguard_default'] else 'No'}", "#eff6ff", "#2563eb", "#1e40af"),
        ("Trunk / Uplinks", f"{c['trunk_ports']} active", f"STP: {s['stp_mode']}", "#fff7ed", "#ea580c", "#9a3412"),
        ("SVIs / L3 Interfaces", f"{c['svis']} SVIs | {c['vlans']} VLANs", f"DHCP Snoop: {'On' if s['dhcp_snooping'] else 'Off'} | DAI: {'On' if s['dai'] else 'Off'}", "#f8fafc", "#64748b", "#334155"),
        ("Mgmt & Telemetry", f"AAA: {'Yes' if s['aaa_new_model'] else 'No'} | SSHv2: {'Yes' if s['ssh_v2'] else 'No'}", f"NTP: {len(s['ntp_servers'])} | Syslog: {len(s['syslog_hosts'])}", "#fef2f2" if s["http_enabled"] or s["snmp_communities"] else "#f0fdf4", "#dc2626" if s["http_enabled"] or s["snmp_communities"] else "#16a34a", "#991b1b" if s["http_enabled"] or s["snmp_communities"] else "#166534"),
    ]
    coords = [(20, 26), (20, 126), (620, 26), (620, 126)]
    lines_svg = []
    boxes_svg = []
    for (x, y), (title, line1, line2, fill, stroke, tc) in zip(coords, nodes):
        lx1 = x + 220 if x < 400 else x
        lx2 = 355 if x < 400 else 505
        lines_svg.append(f'<line x1="{lx1}" y1="{y+32}" x2="{lx2}" y2="110" stroke="#94a3b8" stroke-width="1.8"/>')
        boxes_svg.append(
            f'<rect x="{x}" y="{y}" width="220" height="64" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
            f'<text x="{x+110}" y="{y+21}" text-anchor="middle" fill="{tc}" font-size="11.5" font-weight="700">{_esc(title)}</text>'
            f'<text x="{x+110}" y="{y+38}" text-anchor="middle" fill="#334155" font-size="10">{_esc(line1)}</text>'
            f'<text x="{x+110}" y="{y+53}" text-anchor="middle" fill="#475569" font-size="9.2">{_esc(line2)}</text>'
        )

    center = (
        f'<rect x="355" y="68" width="150" height="84" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="2"/>'
        f'<text x="430" y="99" text-anchor="middle" fill="#ffffff" font-size="13" font-weight="700">{_esc(audit["hostname"])}</text>'
        f'<text x="430" y="117" text-anchor="middle" fill="#93c5fd" font-size="10">{_esc(audit["vendor"])}</text>'
        f'<text x="430" y="133" text-anchor="middle" fill="#cbd5e1" font-size="9.5">{c["active_interfaces"]}/{c["interfaces"]} Active Ports</text>'
    )
    return f"""
<div class="diagram-card">
  <div class="diagram-title">{_esc(audit["hostname"])} Switch Architecture &amp; Security Posture</div>
  <svg viewBox="0 0 860 216" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: 'Segoe UI', Arial, sans-serif;">
    <g>{''.join(lines_svg)}</g>
    {center}
    {''.join(boxes_svg)}
  </svg>
</div>"""


def render_switch_markdown(audit: dict[str, Any]) -> str:
    """Render a full structured Markdown audit report for a network switch configuration."""
    s = audit["system"]
    c = audit["counts"]
    sev = audit["severity_counts"]
    lines: list[str] = [
        f"# Network Switch (`{audit['hostname']}`) Security & Configuration Audit Report",
        "",
        f"**Target Configuration**: `{audit['filename']}` ({audit['total_lines']:,} lines)  ",
        f"**Device Hostname**: `{audit['hostname']}` ({audit['vendor']})  ",
        f"**OS / Version**: `{audit['os_version']}`  ",
        f"**Audit Date**: {audit['audit_date']}  ",
        f"**Scope**: {c['interfaces']} Interfaces ({c['active_interfaces']} active), {c['access_ports']} Access Ports, {c['trunk_ports']} Trunks, {c['svis']} SVIs, {c['vlans']} Defined VLANs",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"Findings breakdown: **{sev['Critical']} Critical**, **{sev['High']} High**, **{sev['Medium']} Medium**, **{sev['Low']} Low/Hygiene**.",
        "",
    ]

    crit_high = [f for f in audit["findings"] if f["severity"] in ("Critical", "High")][:4]
    if crit_high:
        lines.append("> [!CAUTION]")
        lines.append("> **Top Urgent Risks**:")
        for idx, f in enumerate(crit_high, 1):
            lines.append(f"> {idx}. **[{f['fid']}] {f['title']}**: {f['impact']}")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 2. Device Profile & Control Plane Posture",
        "",
        "| Parameter | Detected Configuration |",
        "| :--- | :--- |",
        f"| **Hostname / Vendor** | `{audit['hostname']}` / `{audit['vendor']}` |",
        f"| **AAA / TACACS+ / RADIUS** | `aaa new-model`: `{s['aaa_new_model']}`, External AAA: `{s['tacacs_radius']}` |",
        f"| **SSH / HTTP / Password Enc** | `SSHv2`: `{s['ssh_v2']}`, `HTTP`: `{s['http_enabled']}`, `HTTPS`: `{s['https_enabled']}`, `svc-pw-enc`: `{s['svc_pw_enc']}` |",
        f"| **SNMP** | v1/v2c communities: `{len(s['snmp_communities'])}` | SNMPv3 users: `{len(s['snmp_v3_users'])}` |",
        f"| **STP & L2 Protections** | Mode: `{s['stp_mode']}`, BPDU Guard Def: `{s['bpduguard_default']}`, DHCP Snooping: `{s['dhcp_snooping']}`, DAI: `{s['dai']}` |",
        f"| **NTP / Syslog** | NTP servers: `{', '.join(s['ntp_servers']) or 'None'}` | Syslog: `{', '.join(s['syslog_hosts']) or 'None'}` |",
        "",
    ])

    cis = audit.get("cis_benchmark")
    if cis and cis.get("controls"):
        lines.extend([
            "---",
            "",
            f"## 3. CIS Benchmark Comparison — {cis['benchmark_name']}",
            "",
            f"**Compliance Score**: **{cis['score_pct']}%** (`{cis['passed']}` Pass, `{cis['partial']}` Partial, `{cis['failed']}` Fail, `{cis['not_applicable']}` N/A out of `{cis['total']}` controls)",
            "",
            "| Control ID | Section | Level | CIS Requirement | Current Switch Config | Status | Remediation |",
            "| :--- | :--- | :-: | :--- | :--- | :-: | :--- |",
        ])
        for ctrl in cis["controls"]:
            lines.append(
                f"| `{ctrl['id']}` | {ctrl['section']} | {ctrl['level']} | {ctrl['title']} | {ctrl['observed']} | **{ctrl['status']}** | {ctrl['remediation']} |"
            )
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. Detailed Security Findings",
        "",
    ])

    for sev_level in ("Critical", "High", "Medium", "Low"):
        group = [f for f in audit["findings"] if f["severity"] == sev_level]
        if not group:
            continue
        lines.append(f"### {sev_level} Findings ({len(group)})")
        lines.append("")
        for f in group:
            lines.append(f"#### [{f['fid']}] {f['title']}")
            lines.append(f"* **Location**: {', '.join(f['locations'])}")
            lines.append("* **Evidence**:")
            for ev in f["evidence"]:
                lines.append(f"  * {ev}")
            lines.append(f"* **Impact**: {f['impact']}")
            lines.append("* **Remediation**:")
            for rem in f["remediation"]:
                lines.append(f"  * {rem}")
            lines.append("")

    lines.extend([
        "---",
        "",
        "## 5. Interface & Port Security Matrix",
        "",
        "| Interface | Status | Mode / VLAN | IP / Description | L2 Security Controls |",
        "| :--- | :-: | :--- | :--- | :--- |",
    ])
    for intf in audit["interfaces"]:
        st = "Shut" if intf["shutdown"] else "Active"
        mode_str = intf["switchport_mode"] or intf["type"]
        if intf["access_vlan"]:
            mode_str += f" (VLAN {intf['access_vlan']})"
        elif intf["native_vlan"] or intf["allowed_vlans"]:
            mode_str += f" (Native {intf['native_vlan'] or '1'}, Allow {intf['allowed_vlans'] or 'all'})"
        ip_desc = intf["ip_address"] or intf["description"] or "—"
        ctrls = [k for k, cond in (
            ("NoNeg", intf["nonegotiate"]), ("BPDU-G", intf["bpduguard"]), ("Root-G", intf["rootguard"]),
            ("P-Sec", intf["port_security"]), ("DHCP-T", intf["dhcp_trust"]), ("DAI-T", intf["dai_trust"]),
            ("IPSG", intf["ip_verify_source"]), ("Storm", intf["storm_control"]),
        ) if cond]
        lines.append(f"| `{intf['name']}` | {st} | `{mode_str}` | `{ip_desc}` | `{', '.join(ctrls) or 'None'}` |")
    return "\n".join(lines)


def render_switch_html(audit: dict[str, Any]) -> str:
    """Render a publication-grade offline HTML report for a network switch configuration."""
    s = audit["system"]
    c = audit["counts"]
    sev = audit["severity_counts"]
    donut_svg = _build_donut_svg(sev)
    topo_svg = _build_switch_topology_svg(audit)

    urgent = [f for f in audit["findings"] if f["severity"] in ("Critical", "High")][:4]
    urgent_html = ""
    if urgent:
        items = "".join(
            f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['impact'])}</li>"
            for f in urgent
        )
        urgent_html = f"""
        <div class="callout-caution">
          <div class="callout-title">CAUTION — Most Urgent Switch Risks Requiring Immediate Attention</div>
          <ol>{items}</ol>
        </div>"""

    sys_rows = [
        ("Hostname / Vendor", f"<code>{_esc(audit['hostname'])}</code> / <code>{_esc(audit['vendor'])}</code>", f"OS: {_esc(audit['os_version'])}"),
        ("AAA & Authentication", f"<code>aaa new-model</code>: <code>{s['aaa_new_model']}</code> | External TACACS/RADIUS: <code>{s['tacacs_radius']}</code>", f"Password Enc: {s['svc_pw_enc']}"),
        ("Remote Management", f"SSHv2: <code>{s['ssh_v2']}</code> | HTTP: <code>{s['http_enabled']}</code> | HTTPS: <code>{s['https_enabled']}</code>", f"HTTP ACL: {s['http_acl']}"),
        ("SNMP Posture", f"v1/v2c Communities: <code>{len(s['snmp_communities'])}</code> | SNMPv3 Users: <code>{len(s['snmp_v3_users'])}</code>", "Migrate to SNMPv3 authPriv" if s["snmp_communities"] else "Compliant"),
        ("Spanning Tree (STP)", f"Mode: <code>{_esc(s['stp_mode'])}</code>", f"Global BPDU Guard Default: {s['bpduguard_default']}"),
        ("First-Hop L2 Security", f"DHCP Snooping: <code>{s['dhcp_snooping']}</code> | DAI: <code>{s['dai']}</code>", f"Access: {c['access_ports']} | Trunks: {c['trunk_ports']}"),
        ("NTP & Syslog Telemetry", f"NTP: <code>{_esc(', '.join(s['ntp_servers']) or 'None')}</code> (Auth: {s['ntp_auth']})", f"Syslog: {_esc(', '.join(s['syslog_hosts']) or 'None')} | Timestamps: {s['timestamps']}"),
        ("Banners & Discovery", f"Login Banner: <code>{s['banner']}</code>", f"CDP Disabled Globally: {s['cdp_disabled']}"),
    ]
    sys_table = "".join(
        f"<tr><td><strong>{_esc(k)}</strong></td><td>{v}</td><td>{_esc(n)}</td></tr>"
        for k, v, n in sys_rows
    )

    vty_rows = "".join(
        f"<tr><td><code>{_esc(ln['name'])}</code></td>"
        f"<td><code>{_esc(ln['transport_input'] or 'Default / All')}</code></td>"
        f"<td><code>{_esc(ln['access_class'] or 'NONE')}</code></td>"
        f"<td><code>{_esc(ln['login_mode'] or ('NO LOGIN' if ln['no_login'] else 'Default'))}</code></td>"
        f"<td><code>{_esc(ln['exec_timeout'] or 'Default')}</code></td></tr>"
        for ln in audit["vty_con_lines"]
    )
    vty_section = ""
    if vty_rows:
        vty_section = f"""
        <h3>3.1 Console &amp; VTY Line Posture</h3>
        <table>
          <thead><tr><th>Line</th><th>Transport Input</th><th>Access-Class ACL</th><th>Login Mode</th><th>Exec-Timeout</th></tr></thead>
          <tbody>{vty_rows}</tbody>
        </table>"""

    vlan_rows = "".join(
        f"<tr><td><code>{ _esc(vid) }</code></td><td>{_esc(vname)}</td><td>{'Default Management Risk' if vid == '1' else 'Standard VLAN'}</td></tr>"
        for vid, vname in sorted(audit["vlans"].items(), key=lambda x: int(x[0]) if x[0].isdigit() else 9999)
    )
    vlan_section = ""
    if vlan_rows:
        vlan_section = f"""
        <h3>3.2 Defined VLANs ({len(audit['vlans'])})</h3>
        <table>
          <thead><tr><th>VLAN ID</th><th>Name</th><th>Audit Note</th></tr></thead>
          <tbody>{vlan_rows}</tbody>
        </table>"""

    cis = audit.get("cis_benchmark") or {}
    cis_section = ""
    if cis.get("controls"):
        status_badge_map = {
            "PASS": '<span class="sev sev-ok">PASS</span>',
            "PARTIAL": '<span class="sev sev-med">PARTIAL</span>',
            "FAIL": '<span class="sev sev-crit">FAIL</span>',
            "N/A": '<span class="sev" style="background:#64748b;">N/A</span>',
        }
        cis_rows = "".join(
            f"<tr><td><code>{_esc(ctrl['id'])}</code><br/><small>{_esc(ctrl['level'])}</small></td>"
            f"<td>{_esc(ctrl['section'])}</td>"
            f"<td><strong>{_esc(ctrl['title'])}</strong><br/><small>{_md_inline_to_html(ctrl['expected'])}</small></td>"
            f"<td>{_md_inline_to_html(ctrl['observed'])}</td>"
            f"<td>{status_badge_map.get(ctrl['status'], _esc(ctrl['status']))}</td>"
            f"<td>{_md_inline_to_html(ctrl['remediation']) if ctrl['status'] != 'PASS' else 'Compliant'}</td></tr>"
            for ctrl in cis["controls"]
        )
        score_pct = cis.get("score_pct", 0)
        bar_color = "#16a34a" if score_pct >= 80 else ("#d97706" if score_pct >= 50 else "#dc2626")
        cis_section = f"""
  <h2>4. CIS Benchmark Comparison — {_esc(cis.get('benchmark_name', 'CIS Switch Baseline'))}</h2>
  <div class="diagram-card" style="padding:10px 14px;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:6px;">
      <div><strong>CIS Compliance Score:</strong> <span style="font-size:13pt;font-weight:700;color:{bar_color};">{score_pct}%</span></div>
      <div style="font-size:8.6pt;">
        <span class="sev sev-ok">PASS: {cis.get('passed', 0)}</span>
        <span class="sev sev-med">PARTIAL: {cis.get('partial', 0)}</span>
        <span class="sev sev-crit">FAIL: {cis.get('failed', 0)}</span>
        <span class="sev" style="background:#64748b;">N/A: {cis.get('not_applicable', 0)}</span>
      </div>
    </div>
    <div style="height:9px;background:#e2e8f0;border-radius:999px;overflow:hidden;">
      <div style="width:{score_pct}%;height:100%;background:{bar_color};"></div>
    </div>
  </div>
  <table>
    <thead><tr><th>Control</th><th>Section</th><th>CIS Benchmark Requirement</th><th>Observed Configuration</th><th>Status</th><th>Remediation</th></tr></thead>
    <tbody>{cis_rows}</tbody>
  </table>"""

    sev_badge_map = {
        "Critical": '<span class="sev sev-crit">CRITICAL</span>',
        "High": '<span class="sev sev-high">HIGH</span>',
        "Medium": '<span class="sev sev-med">MEDIUM</span>',
        "Low": '<span class="sev sev-low">LOW</span>',
    }
    findings_blocks = []
    for idx_sec, sev_level in enumerate(("Critical", "High", "Medium", "Low"), 5):
        group = [f for f in audit["findings"] if f["severity"] == sev_level]
        if not group:
            continue
        cards = []
        for f in group:
            ev_li = "".join(f"<li>{_md_inline_to_html(e)}</li>" for e in f["evidence"])
            rem_li = "".join(f"<li>{_md_inline_to_html(r)}</li>" for r in f["remediation"])
            cards.append(f"""
            <div class="finding-card">
              <h3>{sev_badge_map[sev_level]} [{_esc(f['fid'])}] {_esc(f['title'])}</h3>
              <p class="loc"><strong>Location:</strong> {_esc(', '.join(f['locations']))}</p>
              <p><strong>Evidence:</strong></p>
              <ul>{ev_li}</ul>
              <p><strong>Impact:</strong> {_md_inline_to_html(f['impact'])}</p>
              <p><strong>Remediation:</strong></p>
              <ul>{rem_li}</ul>
            </div>""")
        findings_blocks.append(f"<h2>{idx_sec}. {sev_level} Findings ({len(group)})</h2>" + "".join(cards))

    intf_rows = []
    for intf in audit["interfaces"]:
        lstr = f"L{intf['lines'][0]}–{intf['lines'][1]}" if intf.get("lines") else "—"
        st = '<span class="sev sev-low">Shut</span>' if intf["shutdown"] else '<span class="sev sev-ok">Active</span>'
        mode_str = intf["switchport_mode"] or intf["type"]
        if intf["access_vlan"]:
            mode_str += f" (VLAN {intf['access_vlan']})"
        elif intf["native_vlan"] or intf["allowed_vlans"]:
            mode_str += f" (Native {intf['native_vlan'] or '1'}, Allow {intf['allowed_vlans'] or 'all'})"
        ip_desc = intf["ip_address"] or intf["description"] or "—"
        ctrls = [k for k, cond in (
            ("NoNeg", intf["nonegotiate"]), ("BPDU-G", intf["bpduguard"]), ("Root-G", intf["rootguard"]),
            ("P-Sec", intf["port_security"]), ("DHCP-T", intf["dhcp_trust"]), ("DAI-T", intf["dai_trust"]),
            ("IPSG", intf["ip_verify_source"]), ("Storm", intf["storm_control"]),
        ) if cond]
        intf_rows.append(
            f"<tr><td><code>{_esc(intf['name'])}</code><br/><small>{lstr}</small></td>"
            f"<td>{st}</td><td><code>{_esc(mode_str)}</code></td>"
            f"<td><code>{_esc(ip_desc)}</code></td>"
            f"<td><code>{_esc(', '.join(ctrls) or 'None')}</code></td></tr>"
        )

    crit_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] == "Critical"]
    high_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] == "High"]
    med_low_list = [f"<li><strong>[{_esc(f['fid'])}] {_esc(f['title'])}:</strong> {_md_inline_to_html(f['remediation'][0])}</li>" for f in audit["findings"] if f["severity"] in ("Medium", "Low")]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Switch Audit Report — {_esc(audit['hostname'])}</title>
<style>
  @page {{
    size: A4;
    margin: 14mm 12mm 16mm 12mm;
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
    @bottom-left {{
      content: "{_esc(audit['hostname'])} Switch Security Audit Report — Confidential";
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; font-size: 9.3pt; line-height: 1.46; color: #1e293b; margin: 0; padding: 0; }}
  .cover-banner {{ background: linear-gradient(135deg, #0f172a 0%, #0f766e 100%); color: #ffffff; padding: 18px 22px; border-radius: 8px; margin-bottom: 14px; }}
  .cover-banner .eyebrow {{ font-size: 8pt; text-transform: uppercase; letter-spacing: 1.4px; color: #99f6e4; font-weight: 600; margin-bottom: 4px; }}
  .cover-banner h1 {{ margin: 0 0 6px 0; font-size: 17pt; color: #ffffff; }}
  .cover-banner .sub {{ font-size: 9pt; color: #cbd5e1; margin: 0; }}
  h2 {{ font-size: 12.5pt; color: #0f172a; border-bottom: 2px solid #cbd5e1; padding-bottom: 4px; margin: 16px 0 8px 0; page-break-after: avoid; }}
  h3 {{ font-size: 10.2pt; color: #0f766e; margin: 10px 0 4px 0; page-break-after: avoid; }}
  p, ul, ol {{ margin: 4px 0 7px 0; }}
  li {{ margin-bottom: 2.5px; }}
  code {{ font-family: Consolas, 'Courier New', monospace; font-size: 8.2pt; background: #f1f5f9; color: #0f172a; padding: 1px 4px; border-radius: 3px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 7px 0 12px 0; font-size: 7.9pt; }}
  th {{ background: #0f172a; color: #ffffff; font-weight: 600; text-align: left; padding: 5px; border: 1px solid #1e293b; }}
  td {{ padding: 4px 5px; border: 1px solid #cbd5e1; vertical-align: top; word-break: break-word; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  tr {{ page-break-inside: avoid; }}
  thead {{ display: table-header-group; }}
  .callout-caution {{ background: #fef2f2; border: 1px solid #fecaca; border-left: 5px solid #dc2626; border-radius: 6px; padding: 10px 14px; margin: 10px 0 12px 0; page-break-inside: avoid; }}
  .callout-title {{ color: #991b1b; font-weight: 700; font-size: 9.5pt; margin-bottom: 5px; }}
  .finding-card {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px 12px; margin-bottom: 9px; background: #ffffff; page-break-inside: avoid; }}
  .finding-card .loc {{ color: #475569; font-size: 8.6pt; }}
  .diagram-card {{ border: 1px solid #e2e8f0; background: #ffffff; border-radius: 8px; padding: 10px 12px; margin: 8px 0 12px 0; page-break-inside: avoid; }}
  .diagram-title {{ font-size: 9.5pt; font-weight: 700; color: #0f172a; margin-bottom: 6px; text-align: center; }}
  .pie-wrap {{ display: flex; align-items: center; justify-content: center; gap: 26px; }}
  .pie-legend {{ display: flex; flex-direction: column; gap: 6px; font-size: 9pt; }}
  .leg-item {{ display: flex; align-items: center; gap: 8px; }}
  .dot {{ width: 11px; height: 11px; border-radius: 3px; display: inline-block; }}
  .sev {{ display: inline-block; font-size: 6.8pt; font-weight: 700; padding: 1px 5px; border-radius: 3px; color: #ffffff; vertical-align: middle; margin-right: 3px; }}
  .sev-crit {{ background: #dc2626; }}
  .sev-high {{ background: #ea580c; }}
  .sev-med  {{ background: #d97706; }}
  .sev-low  {{ background: #2563eb; }}
  .sev-ok   {{ background: #16a34a; }}
</style>
</head>
<body>
  <div class="cover-banner">
    <div class="eyebrow">Network Switch Security &amp; Configuration Audit</div>
    <h1>{_esc(audit['hostname'])} — Switch Security Audit Report</h1>
    <p class="sub">File: {_esc(audit['filename'])} ({audit['total_lines']:,} lines) &nbsp;|&nbsp; Platform: {_esc(audit['vendor'])} &nbsp;|&nbsp; OS: {_esc(audit['os_version'])} &nbsp;|&nbsp; Date: {_esc(audit['audit_date'])}</p>
  </div>

  <h2>1. Executive Summary</h2>
  {donut_svg}
  {urgent_html}

  <h2>2. Device Profile &amp; Control Plane Posture</h2>
  <table>
    <thead><tr><th>Parameter</th><th>Detected Configuration</th><th>Audit Notes</th></tr></thead>
    <tbody>{sys_table}</tbody>
  </table>

  <h2>3. Switch Architecture, VTY Lines &amp; VLANs</h2>
  {topo_svg}
  {vty_section}
  {vlan_section}

  {cis_section}

  {''.join(findings_blocks)}

  <h2>9. Interface &amp; Port Security Matrix ({c['interfaces']} Interfaces)</h2>
  <table>
    <thead><tr><th>Interface</th><th>Status</th><th>Mode / VLAN</th><th>IP / Description</th><th>L2 Security Controls</th></tr></thead>
    <tbody>{''.join(intf_rows) or '<tr><td colspan="5">No interfaces parsed.</td></tr>'}</tbody>
  </table>

  <h2>10. Prioritized Remediation Roadmap</h2>
  <h3>Phase 1: Immediate Actions (0–24 Hours)</h3>
  <ol>{''.join(crit_list) or '<li>No Critical items flagged.</li>'}</ol>
  <h3>Phase 2: Short-Term Hardening (1–7 Days)</h3>
  <ol>{''.join(high_list) or '<li>No High items flagged.</li>'}</ol>
  <h3>Phase 3: Architectural &amp; Hygiene Modernization (7–30 Days)</h3>
  <ol>{''.join(med_low_list) or '<li>No Medium/Low items flagged.</li>'}</ol>
</body>
</html>"""


def _find_browser_executable() -> str:
    """Locate Chrome or Microsoft Edge executable for headless PDF generation."""
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for path in candidates:
        if Path(path).exists():
            return path
    raise FileNotFoundError("Neither Google Chrome nor Microsoft Edge was found for PDF rendering.")


def generate_pdf_from_html(html_text: str, output_pdf_path: Path) -> Path:
    """Render HTML to PDF using headless Chrome/Edge."""
    browser = _find_browser_executable()
    output_pdf_path = Path(output_pdf_path).resolve()
    output_pdf_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="panos_audit_pdf_") as tmpdir:
        tmp = Path(tmpdir)
        html_file = tmp / "report.html"
        profile_dir = tmp / "browser_profile"
        html_file.write_text(html_text, encoding="utf-8")

        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile_dir}",
            f"--print-to-pdf={output_pdf_path}",
            html_file.as_uri(),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0 or not output_pdf_path.exists():
            raise RuntimeError(f"PDF conversion failed (rc={res.returncode}): {res.stderr or res.stdout}")
    return output_pdf_path
