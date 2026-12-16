"""Core scanner orchestration for auditing MCP client configurations."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .discovery import default_client_config_paths, discover_configs_in_directory, parse_mcp_config
from .models import (
    GovernancePolicy,
    MCPServerEntry,
    Provenance,
    ScanReport,
    ScanSummary,
    Severity,
)
from .rules import classify_provenance, evaluate_server_risks, extract_package_or_endpoint


def load_policy(policy_path: Path | None) -> GovernancePolicy:
    """Load an organization governance policy JSON file, or return defaults."""
    if policy_path is None:
        return GovernancePolicy()

    raw = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file must contain a JSON object: {policy_path}")

    return GovernancePolicy(
        approved_packages=set(raw.get("approved_packages", [])),
        approved_domains=set(raw.get("approved_domains", [])),
        approved_server_names=set(raw.get("approved_server_names", [])),
        blocked_packages=set(raw.get("blocked_packages", [])),
        internal_scopes=set(raw.get("internal_scopes", [])),
        require_version_pinning=bool(raw.get("require_version_pinning", True)),
        allow_http_localhost=bool(raw.get("allow_http_localhost", True)),
    )


def scan_config_file(config_path: Path, policy: GovernancePolicy | None = None) -> ScanReport:
    """Scan a single MCP configuration file."""
    return scan_paths([config_path], policy=policy)


def scan_paths(
    targets: Iterable[Path],
    policy: GovernancePolicy | None = None,
    auto_discover: bool = False,
) -> ScanReport:
    """Scan one or more files/directories (plus optional default OS client configs)."""
    active_policy = policy or GovernancePolicy()
    config_files: list[Path] = []
    seen: set[Path] = set()

    def _add_file(p: Path) -> None:
        resolved = p.resolve()
        if resolved not in seen:
            seen.add(resolved)
            config_files.append(p)

    for target in targets:
        if target.is_dir():
            for discovered in discover_configs_in_directory(target):
                _add_file(discovered)
        elif target.is_file():
            _add_file(target)

    if auto_discover:
        for default_cfg in default_client_config_paths():
            _add_file(default_cfg)

    servers: list[MCPServerEntry] = []
    parse_errors: list[dict[str, str]] = []

    for cfg in config_files:
        try:
            raw_servers = parse_mcp_config(cfg)
        except Exception as exc:
            parse_errors.append({"path": str(cfg), "error": str(exc)})
            continue

        for raw in raw_servers:
            pkg_or_endpoint, pinned = extract_package_or_endpoint(raw)
            provenance, governed = classify_provenance(
                name=raw["name"],
                package_or_endpoint=pkg_or_endpoint,
                transport=raw["transport"],
                command=raw["command"],
                policy=active_policy,
            )

            entry = MCPServerEntry(
                name=raw["name"],
                client=raw["client"],
                config_path=raw["config_path"],
                transport=raw["transport"],
                provenance=provenance,
                package_or_endpoint=pkg_or_endpoint,
                pinned=pinned,
                governed=governed,
                disabled=raw["disabled"],
                command=raw["command"],
                args=raw["args"],
                env_keys=sorted(raw["env"].keys()),
                url=raw["url"],
            )
            entry.findings = evaluate_server_risks(entry, raw, active_policy)
            entry.recompute_risk()
            servers.append(entry)

    servers.sort(key=lambda s: (-s.risk_score, s.name.lower()))
    summary = _build_summary(config_files, servers)

    return ScanReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        scanned_files=[str(p) for p in config_files],
        parse_errors=parse_errors,
        servers=servers,
        summary=summary,
    )


def _build_summary(config_files: list[Path], servers: list[MCPServerEntry]) -> ScanSummary:
    total = len(servers)
    third_party = sum(1 for s in servers if s.is_third_party)
    governed = sum(1 for s in servers if s.governed)
    ungoverned_tp = sum(1 for s in servers if s.provenance == Provenance.THIRD_PARTY_UNGOVERNED)
    unpinned = sum(1 for s in servers if not s.pinned)

    counts = {sev.value: 0 for sev in Severity}
    highest = Severity.INFO
    for server in servers:
        for finding in server.findings:
            counts[finding.severity.value] += 1
            if finding.severity.rank > highest.rank:
                highest = finding.severity

    return ScanSummary(
        configs_scanned=len(config_files),
        total_servers=total,
        third_party_servers=third_party,
        third_party_ratio=(third_party / total) if total else 0.0,
        governed_servers=governed,
        governance_coverage_ratio=(governed / total) if total else 1.0,
        ungoverned_third_party_servers=ungoverned_tp,
        unpinned_servers=unpinned,
        findings_by_severity=counts,
        highest_severity=highest,
    )
