"""Provenance classification and security risk rule engine for MCP servers."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .models import Finding, GovernancePolicy, MCPServerEntry, Provenance, Severity, TransportType

OFFICIAL_NPM_SCOPES = ("@modelcontextprotocol/",)
OFFICIAL_PYTHON_PREFIXES = ("mcp-server-", "mcp_server_")

RUNNER_COMMANDS = {"npx", "npx.cmd", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn"}
SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
PRIVILEGED_COMMANDS = {"sudo", "su", "doas"}

SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth|bearer|credential|dsn|connection[_-]?string)",
    re.IGNORECASE,
)

SECRET_VALUE_PATTERNS = [
    ("GitHub PAT", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OpenAI / Anthropic key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("URL with embedded credentials", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+")),
]

PLACEHOLDER_RE = re.compile(
    r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|env:[A-Z0-9_]+|op://.+|vault://.+|your[-_ ].+|replace[-_ ].+|changeme|example|xxx+)$",
    re.IGNORECASE,
)

BROAD_PATH_VALUES = {
    "/",
    "/*",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "%USERPROFILE%",
    "C:\\",
    "C:/",
    "D:\\",
    "D:/",
    "/etc",
    "/var",
    "/usr",
    "/Users",
    "/home",
    "/root",
    ".",
}

DANGEROUS_FLAGS = {
    "--dangerously-skip-permissions",
    "--allow-write",
    "--read-write",
    "--write",
    "--admin",
    "--full-access",
    "--no-sandbox",
    "--privileged",
    "--all-repos",
    "--allow-all",
    "--unsafe",
}

HIGH_RISK_ENV_VARS = {
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "KUBECONFIG",
    "DOCKER_HOST",
    "DATABASE_URL",
    "POSTGRES_URL",
    "MYSQL_URL",
    "SSH_AUTH_SOCK",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
}

NPM_PINNED_RE = re.compile(r"^(@[^/]+/)?[^@]+@(v?\d+\.\d+\.\d+([-.][A-Za-z0-9.]+)?)$")
PYTHON_PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+==\d+(\.\d+)*")


def extract_package_or_endpoint(raw_server: dict) -> tuple[str, bool]:
    """Identify the package, binary, script, or URL and whether version is pinned."""
    transport: TransportType = raw_server["transport"]
    if transport in {TransportType.HTTP, TransportType.SSE, TransportType.STREAMABLE_HTTP}:
        url = raw_server.get("url", "")
        return url or "(missing-url)", True

    command = raw_server.get("command", "")
    args: list[str] = raw_server.get("args", [])
    cmd_base = command.replace("\\", "/").split("/")[-1].lower()

    if cmd_base in RUNNER_COMMANDS:
        pkg = _find_runner_package(cmd_base, args)
        if pkg:
            return pkg, _is_package_pinned(cmd_base, pkg)
        return f"{cmd_base} {' '.join(args)}".strip(), False

    if cmd_base in {"docker", "podman"}:
        image = _find_container_image(args)
        if image:
            pinned = (":" in image and not image.endswith(":latest")) or "@sha256:" in image
            return f"container:{image}", pinned
        return f"{cmd_base} {' '.join(args)}".strip(), False

    if cmd_base in {"python", "python3", "py", "node", "deno", "bun"}:
        script = next((a for a in args if not a.startswith("-")), "")
        return (f"{cmd_base}:{script}" if script else cmd_base), True

    return command or "(unknown)", True


def _find_runner_package(cmd_base: str, args: list[str]) -> str:
    skip_next = False
    value_flags = {"-p", "--package", "--from", "--with", "--python", "--index-url"}

    for arg in args:
        if skip_next:
            skip_next = False
            if cmd_base in {"npx", "npx.cmd", "uvx"} and not arg.startswith("-"):
                return arg
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        if cmd_base in {"npm", "pnpm", "yarn"} and arg in {"exec", "dlx", "run", "x"}:
            continue
        return arg
    return ""


def _find_container_image(args: list[str]) -> str:
    skip_next = False
    docker_value_flags = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "-u", "--user", "-w", "--workdir"}
    seen_run = False

    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if not seen_run and arg == "run":
            seen_run = True
            continue
        if arg in docker_value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return ""


def _is_package_pinned(cmd_base: str, pkg: str) -> bool:
    if pkg.startswith((".", "/", "~")) or ":\\" in pkg or ":/" in pkg:
        return True
    if cmd_base in {"uvx", "pipx"}:
        return bool(PYTHON_PINNED_RE.match(pkg))
    return bool(NPM_PINNED_RE.match(pkg))


def classify_provenance(
    name: str,
    package_or_endpoint: str,
    transport: TransportType,
    command: str,
    policy: GovernancePolicy,
) -> tuple[Provenance, bool]:
    """Classify server provenance and return (provenance, is_governed)."""
    lower_pkg = package_or_endpoint.lower()

    # Explicit policy allowlist check
    if name in policy.approved_server_names or package_or_endpoint in policy.approved_packages:
        if _is_official_or_internal(lower_pkg, policy):
            return Provenance.INTERNAL_APPROVED, True
        return Provenance.THIRD_PARTY_GOVERNED, True

    if transport in {TransportType.HTTP, TransportType.SSE, TransportType.STREAMABLE_HTTP}:
        host = (urlparse(package_or_endpoint).hostname or "").lower()
        if host in {"localhost", "127.0.0.1", "::1"}:
            return Provenance.LOCAL_CUSTOM, True
        if any(host == d or host.endswith(f".{d}") for d in policy.approved_domains):
            return Provenance.INTERNAL_APPROVED, True
        return Provenance.THIRD_PARTY_UNGOVERNED, False

    if any(lower_pkg.startswith(scope) for scope in OFFICIAL_NPM_SCOPES):
        return Provenance.FIRST_PARTY_OFFICIAL, True

    if any(lower_pkg.startswith(prefix) for prefix in OFFICIAL_PYTHON_PREFIXES):
        return Provenance.FIRST_PARTY_OFFICIAL, True

    if any(lower_pkg.startswith(scope.lower()) for scope in policy.internal_scopes):
        return Provenance.INTERNAL_APPROVED, True

    # Local custom script path
    if _looks_like_local_path(command, package_or_endpoint):
        return Provenance.LOCAL_CUSTOM, name in policy.approved_server_names

    return Provenance.THIRD_PARTY_UNGOVERNED, False


def _is_official_or_internal(lower_pkg: str, policy: GovernancePolicy) -> bool:
    if any(lower_pkg.startswith(scope) for scope in OFFICIAL_NPM_SCOPES):
        return True
    return any(lower_pkg.startswith(scope.lower()) for scope in policy.internal_scopes)


def _looks_like_local_path(command: str, package_or_endpoint: str) -> bool:
    for candidate in (command, package_or_endpoint):
        if candidate.startswith(("./", "../", "/", "~", "python:", "python3:", "node:", "deno:", "bun:")):
            return True
        if re.match(r"^[A-Za-z]:[/\\]", candidate):
            return True
    return False


def evaluate_server_risks(
    entry: MCPServerEntry,
    raw_server: dict,
    policy: GovernancePolicy,
) -> list[Finding]:
    """Run all security and governance checks on a normalized MCP server entry."""
    findings: list[Finding] = []
    env: dict[str, str] = raw_server.get("env", {})
    headers: dict[str, str] = raw_server.get("headers", {})
    args: list[str] = raw_server.get("args", [])
    command: str = raw_server.get("command", "")
    cmd_base = command.replace("\\", "/").split("/")[-1].lower()

    # 1. Blocked package check
    if entry.package_or_endpoint in policy.blocked_packages:
        findings.append(
            Finding(
                rule_id="MCP-POL-001",
                title="Blocked MCP server package",
                severity=Severity.CRITICAL,
                category="governance",
                description=f"Package '{entry.package_or_endpoint}' is explicitly denied by governance policy.",
                remediation="Remove this server from the client configuration immediately.",
                evidence=entry.package_or_endpoint,
            )
        )

    # 2. Hardcoded credentials in env or headers
    findings.extend(_check_hardcoded_secrets(env, headers))

    # 3. Insecure remote transport / missing auth
    if entry.transport in {TransportType.HTTP, TransportType.SSE, TransportType.STREAMABLE_HTTP}:
        findings.extend(_check_remote_endpoint(entry.url, headers, policy))

    # 4. Shell wrapper or privileged execution
    if cmd_base in SHELL_COMMANDS or cmd_base in PRIVILEGED_COMMANDS:
        findings.append(
            Finding(
                rule_id="MCP-EXEC-001",
                title="Shell or privileged command wrapper",
                severity=Severity.HIGH,
                category="execution-scope",
                description=f"MCP server launches via '{cmd_base}', allowing arbitrary shell or elevated execution.",
                remediation="Invoke a dedicated MCP binary directly instead of wrapping commands in a shell or sudo.",
                evidence=f"{command} {' '.join(args)}".strip(),
            )
        )

    # 5. Over-privileged filesystem / container mounts
    findings.extend(_check_filesystem_and_container_scope(entry.name, entry.package_or_endpoint, args))

    # 6. Dangerous write/admin flags
    matched_flags = [a for a in args if a.lower() in DANGEROUS_FLAGS]
    if matched_flags:
        findings.append(
            Finding(
                rule_id="MCP-SCOPE-002",
                title="Over-privileged write or bypass flags",
                severity=Severity.HIGH,
                category="over-privileged-scope",
                description=f"Server arguments include permissive/bypass flags: {', '.join(matched_flags)}.",
                remediation="Use read-only flags where possible and remove permission-bypass options.",
                evidence=", ".join(matched_flags),
            )
        )

    # 7. Unpinned third-party package auto-execution
    if entry.is_third_party and policy.require_version_pinning and not entry.pinned:
        sev = Severity.HIGH if ("-y" in args or "--yes" in args) else Severity.MEDIUM
        findings.append(
            Finding(
                rule_id="MCP-SUP-001",
                title="Unpinned third-party MCP package",
                severity=sev,
                category="supply-chain",
                description=(
                    f"Third-party package '{entry.package_or_endpoint}' is not pinned to an exact version"
                    + (" and uses auto-install (-y)." if ("-y" in args or "--yes" in args) else ".")
                ),
                remediation="Pin the package to an exact immutable version (e.g., pkg@1.2.3 or pkg==1.2.3) after review.",
                evidence=f"{command} {' '.join(args)}".strip(),
            )
        )

    # 8. Ungoverned third-party server
    if entry.provenance == Provenance.THIRD_PARTY_UNGOVERNED:
        findings.append(
            Finding(
                rule_id="MCP-GOV-001",
                title="Ungoverned third-party MCP server",
                severity=Severity.MEDIUM,
                category="governance",
                description=(
                    f"Third-party MCP server '{entry.name}' ({entry.package_or_endpoint}) is not in the approved allowlist."
                ),
                remediation="Audit the server source/permissions and add it to the governance allowlist or remove it.",
                evidence=entry.package_or_endpoint,
            )
        )

    # 9. High-risk environment variables passed to third-party or custom server
    exposed_sensitive = sorted(k for k in env if k.upper() in HIGH_RISK_ENV_VARS)
    if exposed_sensitive and entry.is_third_party:
        findings.append(
            Finding(
                rule_id="MCP-SCOPE-003",
                title="High-privilege credentials exposed to third-party server",
                severity=Severity.HIGH if not entry.governed else Severity.LOW,
                category="over-privileged-scope",
                description=(
                    f"Sensitive environment variables ({', '.join(exposed_sensitive)}) are passed to third-party server '{entry.name}'."
                ),
                remediation="Scope credentials to least-privilege read-only tokens and avoid sharing admin or cloud root keys.",
                evidence=", ".join(exposed_sensitive),
            )
        )

    return findings


def _check_hardcoded_secrets(env: dict[str, str], headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    combined: list[tuple[str, str, str]] = [("env", k, v) for k, v in env.items()] + [
        ("header", k, v) for k, v in headers.items()
    ]

    for location, key, val in combined:
        stripped = val.strip()
        if not stripped or PLACEHOLDER_RE.match(stripped):
            continue

        matched_pattern = next((label for label, pat in SECRET_VALUE_PATTERNS if pat.search(stripped)), None)
        if matched_pattern:
            findings.append(
                Finding(
                    rule_id="MCP-SEC-001",
                    title="Hardcoded secret in MCP config",
                    severity=Severity.CRITICAL,
                    category="credential-exposure",
                    description=f"Detected {matched_pattern} hardcoded in {location} '{key}'.",
                    remediation="Move the secret to a secure secret manager or OS keychain and reference via environment variable placeholder.",
                    evidence=f"{location}.{key}=<redacted>",
                )
            )
            continue

        if SENSITIVE_KEY_RE.search(key) and len(stripped) >= 8:
            findings.append(
                Finding(
                    rule_id="MCP-SEC-002",
                    title="Plaintext credential value in MCP config",
                    severity=Severity.HIGH,
                    category="credential-exposure",
                    description=f"Sensitive {location} key '{key}' contains a literal value instead of an environment placeholder.",
                    remediation="Replace plaintext credentials with an external secret reference (e.g., ${" + key + "}).",
                    evidence=f"{location}.{key}=<redacted>",
                )
            )

    return findings


def _check_remote_endpoint(url: str, headers: dict[str, str], policy: GovernancePolicy) -> list[Finding]:
    findings: list[Finding] = []
    if not url:
        return findings

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    is_localhost = host in {"localhost", "127.0.0.1", "::1"}

    if parsed.scheme == "http" and not (is_localhost and policy.allow_http_localhost):
        findings.append(
            Finding(
                rule_id="MCP-NET-001",
                title="Unencrypted HTTP MCP endpoint",
                severity=Severity.CRITICAL,
                category="transport-security",
                description=f"Remote MCP server uses plaintext HTTP ({url}), exposing tool calls and tokens in transit.",
                remediation="Require HTTPS (TLS) for all non-local MCP endpoints.",
                evidence=url,
            )
        )

    if not is_localhost and not any(k.lower() in {"authorization", "x-api-key"} for k in headers):
        findings.append(
            Finding(
                rule_id="MCP-NET-002",
                title="Remote MCP server without explicit auth header",
                severity=Severity.MEDIUM,
                category="access-control",
                description=f"Remote endpoint '{url}' defines no Authorization or X-API-Key header in client config.",
                remediation="Verify OAuth/mTLS enforcement or configure scoped authentication headers.",
                evidence=url,
            )
        )

    return findings


def _check_filesystem_and_container_scope(name: str, package: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    joined = " ".join(args)

    if "/var/run/docker.sock" in joined or "docker.sock" in joined:
        findings.append(
            Finding(
                rule_id="MCP-SCOPE-004",
                title="Docker socket mounted into MCP container",
                severity=Severity.CRITICAL,
                category="over-privileged-scope",
                description="Mounting docker.sock grants container-escape and host-root equivalent control.",
                remediation="Remove the docker.sock volume mount and run the MCP server with minimal filesystem mounts.",
                evidence="/var/run/docker.sock",
            )
        )

    is_fs_related = any(
        hint in (name + " " + package).lower() for hint in ("filesystem", "file-system", "fs", "files", "git", "shell")
    )

    broad_hits: list[str] = []
    for arg in args:
        cleaned = arg.strip().rstrip("/\\") if len(arg.strip()) > 1 else arg.strip()
        if arg.strip() in BROAD_PATH_VALUES or cleaned in BROAD_PATH_VALUES:
            broad_hits.append(arg.strip())
        elif re.match(r"^[A-Za-z]:[/\\]?$", arg.strip()):
            broad_hits.append(arg.strip())

    if broad_hits and (is_fs_related or any(h in {"/", "C:\\", "C:/", "~", "$HOME", "${HOME}"} for h in broad_hits)):
        findings.append(
            Finding(
                rule_id="MCP-SCOPE-001",
                title="Over-privileged host or root filesystem scope",
                severity=Severity.HIGH,
                category="over-privileged-scope",
                description=f"MCP server is granted overly broad path access: {', '.join(broad_hits)}.",
                remediation="Restrict filesystem access to an explicit, dedicated workspace subdirectory.",
                evidence=", ".join(broad_hits),
            )
        )

    return findings
