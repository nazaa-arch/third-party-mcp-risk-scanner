"""Data models for MCP server inventory, governance policy, and risk findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest risk."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 5,
            Severity.MEDIUM: 15,
            Severity.HIGH: 30,
            Severity.CRITICAL: 45,
        }[self]


class TransportType(str, Enum):
    """Transport mechanism declared in an MCP client configuration."""

    STDIO = "stdio"
    HTTP = "http"
    SSE = "sse"
    STREAMABLE_HTTP = "streamable-http"
    UNKNOWN = "unknown"


class Provenance(str, Enum):
    """Origin classification for an MCP server."""

    FIRST_PARTY_OFFICIAL = "first-party-official"
    INTERNAL_APPROVED = "internal-approved"
    THIRD_PARTY_GOVERNED = "third-party-governed"
    THIRD_PARTY_UNGOVERNED = "third-party-ungoverned"
    LOCAL_CUSTOM = "local-custom"


@dataclass(frozen=True)
class Finding:
    """Single security or governance risk detected on an MCP server."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class MCPServerEntry:
    """Normalized inventory record for a configured MCP server."""

    name: str
    client: str
    config_path: str
    transport: TransportType
    provenance: Provenance
    package_or_endpoint: str
    pinned: bool
    governed: bool
    disabled: bool = False
    command: str = ""
    args: list[str] = field(default_factory=list)
    env_keys: list[str] = field(default_factory=list)
    url: str = ""
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    max_severity: Severity = Severity.INFO

    @property
    def is_third_party(self) -> bool:
        return self.provenance in {
            Provenance.THIRD_PARTY_GOVERNED,
            Provenance.THIRD_PARTY_UNGOVERNED,
        }

    def recompute_risk(self) -> None:
        if not self.findings:
            self.risk_score = 0
            self.max_severity = Severity.INFO
            return
        total = sum(f.severity.weight for f in self.findings)
        self.risk_score = min(100, total)
        self.max_severity = max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "client": self.client,
            "config_path": self.config_path,
            "transport": self.transport.value,
            "provenance": self.provenance.value,
            "is_third_party": self.is_third_party,
            "package_or_endpoint": self.package_or_endpoint,
            "pinned": self.pinned,
            "governed": self.governed,
            "disabled": self.disabled,
            "command": self.command,
            "args": list(self.args),
            "env_keys": list(self.env_keys),
            "url": self.url,
            "risk_score": self.risk_score,
            "max_severity": self.max_severity.value,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class GovernancePolicy:
    """Organization allowlist/policy for governing MCP server usage."""

    approved_packages: set[str] = field(default_factory=set)
    approved_domains: set[str] = field(default_factory=set)
    approved_server_names: set[str] = field(default_factory=set)
    blocked_packages: set[str] = field(default_factory=set)
    internal_scopes: set[str] = field(default_factory=set)
    require_version_pinning: bool = True
    allow_http_localhost: bool = True


@dataclass
class ScanSummary:
    """Aggregated inventory & risk posture metrics."""

    configs_scanned: int
    total_servers: int
    third_party_servers: int
    third_party_ratio: float
    governed_servers: int
    governance_coverage_ratio: float
    ungoverned_third_party_servers: int
    unpinned_servers: int
    findings_by_severity: dict[str, int]
    highest_severity: Severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "configs_scanned": self.configs_scanned,
            "total_servers": self.total_servers,
            "third_party_servers": self.third_party_servers,
            "third_party_ratio": round(self.third_party_ratio, 4),
            "governed_servers": self.governed_servers,
            "governance_coverage_ratio": round(self.governance_coverage_ratio, 4),
            "ungoverned_third_party_servers": self.ungoverned_third_party_servers,
            "unpinned_servers": self.unpinned_servers,
            "findings_by_severity": dict(self.findings_by_severity),
            "highest_severity": self.highest_severity.value,
        }


@dataclass
class ScanReport:
    """Complete scan output across one or more MCP configuration files."""

    generated_at: str
    scanned_files: list[str]
    parse_errors: list[dict[str, str]]
    servers: list[MCPServerEntry]
    summary: ScanSummary

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "scanned_files": list(self.scanned_files),
            "parse_errors": list(self.parse_errors),
            "summary": self.summary.to_dict(),
            "servers": [s.to_dict() for s in self.servers],
        }
