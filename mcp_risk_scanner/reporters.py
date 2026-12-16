"""Output formatters (terminal table, JSON, and Markdown) for ScanReport."""

from __future__ import annotations

import json
from .models import ScanReport


def format_json(report: ScanReport) -> str:
    """Serialize a ScanReport as indented JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: ScanReport) -> str:
    """Render a ScanReport as a Markdown audit report."""
    s = report.summary
    lines = [
        "# MCP Server Inventory & Risk Audit Report",
        "",
        f"- **Generated at:** `{report.generated_at}`",
        f"- **Configs scanned:** {s.configs_scanned}",
        f"- **Total MCP servers:** {s.total_servers}",
        f"- **Third-party servers:** {s.third_party_servers} ({s.third_party_ratio:.0%})",
        f"- **Governed servers:** {s.governed_servers} ({s.governance_coverage_ratio:.0%})",
        f"- **Ungoverned third-party servers:** {s.ungoverned_third_party_servers}",
        f"- **Highest severity:** `{s.highest_severity.value.upper()}`",
        "",
        "## Server Inventory",
        "",
        "| Server | Client | Transport | Provenance | Package / Endpoint | Pinned | Risk Score | Max Severity |",
        "| --- | --- | --- | --- | --- | --- | ---: | --- |",
    ]

    for srv in report.servers:
        pinned_label = "Yes" if srv.pinned else "No"
        lines.append(
            f"| `{srv.name}` | {srv.client} | `{srv.transport.value}` | `{srv.provenance.value}` | "
            f"`{srv.package_or_endpoint}` | {pinned_label} | {srv.risk_score}/100 | `{srv.max_severity.value.upper()}` |"
        )

    lines.extend(["", "## Detailed Risk Findings", ""])
    any_findings = False
    for srv in report.servers:
        if not srv.findings:
            continue
        any_findings = True
        lines.append(f"### `{srv.name}` ({srv.client} — `{srv.config_path}`)")
        lines.append("")
        for f in srv.findings:
            lines.append(f"- **[{f.severity.value.upper()}] {f.rule_id}: {f.title}**")
            lines.append(f"  - {f.description}")
            if f.evidence:
                lines.append(f"  - Evidence: `{f.evidence}`")
            lines.append(f"  - Remediation: {f.remediation}")
        lines.append("")

    if not any_findings:
        lines.append("No security or governance findings detected.")
        lines.append("")

    return "\n".join(lines)


def format_table(report: ScanReport) -> str:
    """Render a concise, readable CLI summary table and findings list."""
    s = report.summary
    lines = [
        "Third-Party MCP Server Inventory & Risk Scanner",
        "=" * 54,
        f"Configs scanned         : {s.configs_scanned}",
        f"Total MCP servers       : {s.total_servers}",
        f"Third-party servers     : {s.third_party_servers} ({s.third_party_ratio:.0%})",
        f"Governance coverage     : {s.governed_servers}/{s.total_servers} ({s.governance_coverage_ratio:.0%})",
        f"Ungoverned 3rd-party    : {s.ungoverned_third_party_servers}",
        f"Findings                : "
        + ", ".join(f"{k.upper()}={v}" for k, v in s.findings_by_severity.items() if v > 0 or k in {"critical", "high"}),
        "",
    ]

    if report.parse_errors:
        lines.append("Parse Errors:")
        for err in report.parse_errors:
            lines.append(f"  - {err['path']}: {err['error']}")
        lines.append("")

    if not report.servers:
        lines.append("No MCP server definitions found.")
        return "\n".join(lines)

    headers = ["SERVER", "CLIENT", "PROVENANCE", "SOURCE", "PIN", "RISK", "SEVERITY"]
    rows = [
        [
            srv.name[:22],
            srv.client[:14],
            srv.provenance.value[:22],
            srv.package_or_endpoint[:34],
            "yes" if srv.pinned else "NO",
            f"{srv.risk_score:>3}",
            srv.max_severity.value.upper(),
        ]
        for srv in report.servers
    ]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines.append(fmt.format(*headers))
    lines.append(fmt.format(*("-" * w for w in widths)))
    for row in rows:
        lines.append(fmt.format(*row))

    lines.append("")
    lines.append("Findings:")
    has_finding = False
    for srv in report.servers:
        for f in srv.findings:
            has_finding = True
            lines.append(f"  [{f.severity.value.upper():<8}] {srv.name} :: {f.rule_id} - {f.title}")
            lines.append(f"             {f.description}")
            lines.append(f"             Fix: {f.remediation}")
    if not has_finding:
        lines.append("  None — all scanned MCP servers satisfy current checks.")

    return "\n".join(lines)
