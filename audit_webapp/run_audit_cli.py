"""CLI runner to audit a PAN-OS XML or Switch config file and output PDF/HTML/Markdown."""

from __future__ import annotations

import argparse
from pathlib import Path

from palo_auditor import audit_panos_xml
from report_generator import (
    generate_pdf_from_html,
    render_html,
    render_markdown,
    render_switch_html,
    render_switch_markdown,
)
from switch_auditor import audit_switch_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit a PAN-OS XML or Switch config and generate PDF/HTML/Markdown.")
    parser.add_argument("config_file", type=Path, help="Path to firewall XML or switch config file")
    parser.add_argument("--password", default="", help="Optional decryption password for encrypted #FGBK switch backups")
    parser.add_argument("--pdf", type=Path, help="Optional output PDF path")
    parser.add_argument("--html", type=Path, help="Optional output HTML path")
    parser.add_argument("--md", type=Path, help="Optional output Markdown path")
    args = parser.parse_args()

    raw_bytes = args.config_file.read_bytes()
    text_prefix = raw_bytes[:500].decode("utf-8", errors="replace")
    is_panos_xml = text_prefix.lstrip().startswith("<") and "<config" in text_prefix
    if is_panos_xml:
        text = raw_bytes.decode("utf-8", errors="replace")
        audit = audit_panos_xml(text, filename=args.config_file.name)
        html_text = render_html(audit)
        md_text = render_markdown(audit)
        print(f"[FW:{args.config_file.name}] Host={audit['hostname']} | Sev={audit['severity_counts']} | Rules={audit['counts']['sec_rules']}")
    else:
        audit = audit_switch_config(raw_bytes, filename=args.config_file.name, password=args.password)
        html_text = render_switch_html(audit)
        md_text = render_switch_markdown(audit)
        cis_pct = audit.get("cis_benchmark", {}).get("score_pct", "N/A")
        print(f"[SW:{args.config_file.name}] Host={audit['hostname']} ({audit['vendor']}) | Sev={audit['severity_counts']} | CIS={cis_pct}% | Intfs={audit['counts']['interfaces']}")

    if args.html:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(html_text, encoding="utf-8")
    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(md_text, encoding="utf-8")
    if args.pdf:
        generate_pdf_from_html(html_text, args.pdf)
        print(f"Saved PDF: {args.pdf} ({args.pdf.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
