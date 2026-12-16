export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type TransportType = "stdio" | "http" | "sse" | "streamable-http" | "unknown";

export type Provenance =
  | "first-party-official"
  | "internal-approved"
  | "third-party-governed"
  | "third-party-ungoverned"
  | "local-custom";

export interface GovernancePolicy {
  approvedPackages: string[];
  approvedDomains: string[];
  approvedServerNames: string[];
  blockedPackages: string[];
  internalScopes: string[];
  requireVersionPinning: boolean;
  allowHttpLocalhost: boolean;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  remediation: string;
  evidence: string;
}

export interface MCPServerInventoryItem {
  name: string;
  client: string;
  transport: TransportType;
  provenance: Provenance;
  isThirdParty: boolean;
  packageOrEndpoint: string;
  pinned: boolean;
  governed: boolean;
  command: string;
  args: string[];
  envKeys: string[];
  url: string;
  riskScore: number;
  maxSeverity: Severity;
  findings: Finding[];
}

export interface ScanSummary {
  totalServers: number;
  thirdPartyServers: number;
  thirdPartyRatio: number;
  governedServers: number;
  governanceCoverageRatio: number;
  ungovernedThirdPartyServers: number;
  unpinnedServers: number;
  highestSeverity: Severity;
  findingsBySeverity: Record<Severity, number>;
}

export interface ScanResult {
  servers: MCPServerInventoryItem[];
  summary: ScanSummary;
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 5,
  medium: 15,
  high: 30,
  critical: 45,
};

const OFFICIAL_NPM_SCOPES = ["@modelcontextprotocol/"];
const OFFICIAL_PYTHON_PREFIXES = ["mcp-server-", "mcp_server_"];
const RUNNER_COMMANDS = new Set(["npx", "npx.cmd", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn"]);
const SHELL_COMMANDS = new Set(["sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"]);
const PRIVILEGED_COMMANDS = new Set(["sudo", "su", "doas"]);

const SENSITIVE_KEY_RE =
  /(token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth|bearer|credential|dsn|connection[_-]?string)/i;

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "GitHub PAT", regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/ },
  { label: "GitHub fine-grained token", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "OpenAI / Anthropic key", regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: "AWS Access Key ID", regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "URL with embedded credentials", regex: /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@[^\s/]+/ },
];

const PLACEHOLDER_RE =
  /^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|env:[A-Z0-9_]+|op:\/\/.+|vault:\/\/.+|your[-_ ].+|replace[-_ ].+|changeme|example|xxx+)$/i;

const BROAD_PATHS = new Set([
  "/",
  "/*",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "%USERPROFILE%",
  "C:\\",
  "C:/",
  "/etc",
  "/var",
  "/usr",
  "/Users",
  "/home",
  "/root",
  ".",
]);

const DANGEROUS_FLAGS = new Set([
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
]);

const HIGH_RISK_ENV_VARS = new Set([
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
]);

const NPM_PINNED_RE = /^(@[^/]+\/)?[^@]+@(v?\d+\.\d+\.\d+([-.][A-Za-z0-9.]+)?)$/;
const PYTHON_PINNED_RE = /^[A-Za-z0-9_.-]+==\d+(\.\d+)*/;

export const DEFAULT_POLICY: GovernancePolicy = {
  approvedPackages: [],
  approvedDomains: [],
  approvedServerNames: [],
  blockedPackages: [],
  internalScopes: [],
  requireVersionPinning: true,
  allowHttpLocalhost: true,
};

function detectTransport(raw: Record<string, unknown>): TransportType {
  const explicit = String(raw.type ?? raw.transport ?? "").trim().toLowerCase();
  if (explicit === "stdio" || explicit === "sse" || explicit === "streamable-http" || explicit === "http") {
    return explicit;
  }
  const url = String(raw.url ?? raw.serverUrl ?? "").trim().toLowerCase();
  if (url) {
    return url.includes("/sse") ? "sse" : "http";
  }
  if (raw.command) {
    return "stdio";
  }
  return "unknown";
}

function findRunnerPackage(cmdBase: string, args: string[]): string {
  const valueFlags = new Set(["-p", "--package", "--from", "--with", "--python", "--index-url"]);
  let skipNext = false;

  for (const arg of args) {
    if (skipNext) {
      skipNext = false;
      if ((cmdBase === "npx" || cmdBase === "npx.cmd" || cmdBase === "uvx") && !arg.startsWith("-")) {
        return arg;
      }
      continue;
    }
    if (valueFlags.has(arg)) {
      skipNext = true;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if ((cmdBase === "npm" || cmdBase === "pnpm" || cmdBase === "yarn") && ["exec", "dlx", "run", "x"].includes(arg)) {
      continue;
    }
    return arg;
  }
  return "";
}

function extractPackageOrEndpoint(
  transport: TransportType,
  command: string,
  args: string[],
  url: string,
): { target: string; pinned: boolean } {
  if (transport === "http" || transport === "sse" || transport === "streamable-http") {
    return { target: url || "(missing-url)", pinned: true };
  }
  const cmdBase = command.replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";
  if (RUNNER_COMMANDS.has(cmdBase)) {
    const pkg = findRunnerPackage(cmdBase, args);
    if (!pkg) return { target: `${cmdBase} ${args.join(" ")}`.trim(), pinned: false };
    const isLocal = pkg.startsWith(".") || pkg.startsWith("/") || pkg.startsWith("~");
    const pinned = isLocal
      ? true
      : cmdBase === "uvx" || cmdBase === "pipx"
        ? PYTHON_PINNED_RE.test(pkg)
        : NPM_PINNED_RE.test(pkg);
    return { target: pkg, pinned };
  }
  return { target: command || "(unknown)", pinned: true };
}

function classifyProvenance(
  name: string,
  target: string,
  transport: TransportType,
  command: string,
  policy: GovernancePolicy,
): { provenance: Provenance; governed: boolean } {
  const lower = target.toLowerCase();
  const isOfficial =
    OFFICIAL_NPM_SCOPES.some((s) => lower.startsWith(s)) ||
    OFFICIAL_PYTHON_PREFIXES.some((p) => lower.startsWith(p));
  const isInternalScope = policy.internalScopes.some((s) => lower.startsWith(s.toLowerCase()));

  if (policy.approvedServerNames.includes(name) || policy.approvedPackages.includes(target)) {
    return {
      provenance: isOfficial || isInternalScope ? "internal-approved" : "third-party-governed",
      governed: true,
    };
  }

  if (transport === "http" || transport === "sse" || transport === "streamable-http") {
    try {
      const host = new URL(target).hostname.toLowerCase();
      if (host === "localhost" || host === "127.0.0.1" || host === "::1") {
        return { provenance: "local-custom", governed: true };
      }
      if (policy.approvedDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
        return { provenance: "internal-approved", governed: true };
      }
    } catch {
      // Fallback to ungoverned third-party
    }
    return { provenance: "third-party-ungoverned", governed: false };
  }

  if (isOfficial) return { provenance: "first-party-official", governed: true };
  if (isInternalScope) return { provenance: "internal-approved", governed: true };

  if (
    command.startsWith("./") ||
    command.startsWith("../") ||
    command.startsWith("/") ||
    /^[A-Za-z]:[/\\]/.test(command)
  ) {
    return { provenance: "local-custom", governed: policy.approvedServerNames.includes(name) };
  }

  return { provenance: "third-party-ungoverned", governed: false };
}

export function scanMcpConfigObject(
  config: Record<string, unknown>,
  clientName = "Web Audit Input",
  policy: GovernancePolicy = DEFAULT_POLICY,
): ScanResult {
  const rawServers: Record<string, unknown> =
    (config.mcpServers as Record<string, unknown>) ??
    (config.servers as Record<string, unknown>) ??
    ((config.mcp as Record<string, unknown> | undefined)?.servers as Record<string, unknown>) ??
    {};

  const items: MCPServerInventoryItem[] = [];

  for (const [name, rawVal] of Object.entries(rawServers)) {
    if (!rawVal || typeof rawVal !== "object") continue;
    const raw = rawVal as Record<string, unknown>;
    const transport = detectTransport(raw);
    const command = String(raw.command ?? "").trim();
    const args = Array.isArray(raw.args) ? raw.args.map(String) : [];
    const env = (raw.env && typeof raw.env === "object" ? raw.env : {}) as Record<string, string>;
    const headers = (raw.headers && typeof raw.headers === "object" ? raw.headers : {}) as Record<string, string>;
    const url = String(raw.url ?? raw.serverUrl ?? "").trim();

    const { target, pinned } = extractPackageOrEndpoint(transport, command, args, url);
    const { provenance, governed } = classifyProvenance(name, target, transport, command, policy);
    const isThirdParty = provenance === "third-party-governed" || provenance === "third-party-ungoverned";

    const findings: Finding[] = [];
    const cmdBase = command.replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";

    if (policy.blockedPackages.includes(target)) {
      findings.push({
        ruleId: "MCP-POL-001",
        title: "Blocked MCP server package",
        severity: "critical",
        category: "governance",
        description: `Package '${target}' is explicitly denied by governance policy.`,
        remediation: "Remove this server from the client configuration immediately.",
        evidence: target,
      });
    }

    const secretEntries: Array<[string, string, string]> = [
      ...Object.entries(env).map(([k, v]) => ["env", k, String(v)] as [string, string, string]),
      ...Object.entries(headers).map(([k, v]) => ["header", k, String(v)] as [string, string, string]),
    ];

    for (const [loc, key, value] of secretEntries) {
      const trimmed = value.trim();
      if (!trimmed || PLACEHOLDER_RE.test(trimmed)) continue;
      const pattern = SECRET_PATTERNS.find((p) => p.regex.test(trimmed));
      if (pattern) {
        findings.push({
          ruleId: "MCP-SEC-001",
          title: "Hardcoded secret in MCP config",
          severity: "critical",
          category: "credential-exposure",
          description: `Detected ${pattern.label} hardcoded in ${loc} '${key}'.`,
          remediation: "Move the secret to a secret manager and reference an environment variable placeholder.",
          evidence: `${loc}.${key}=<redacted>`,
        });
      } else if (SENSITIVE_KEY_RE.test(key) && trimmed.length >= 8) {
        findings.push({
          ruleId: "MCP-SEC-002",
          title: "Plaintext credential value in MCP config",
          severity: "high",
          category: "credential-exposure",
          description: `Sensitive ${loc} key '${key}' contains a literal value instead of a placeholder.`,
          remediation: `Replace literal credential with \${${key}}.`,
          evidence: `${loc}.${key}=<redacted>`,
        });
      }
    }

    if (transport === "http" || transport === "sse" || transport === "streamable-http") {
      try {
        const parsed = new URL(url);
        const host = parsed.hostname.toLowerCase();
        const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1";
        if (parsed.protocol === "http:" && !(isLocal && policy.allowHttpLocalhost)) {
          findings.push({
            ruleId: "MCP-NET-001",
            title: "Unencrypted HTTP MCP endpoint",
            severity: "critical",
            category: "transport-security",
            description: `Remote MCP endpoint '${url}' uses plaintext HTTP.`,
            remediation: "Switch the remote endpoint to HTTPS (TLS).",
            evidence: url,
          });
        }
        const hasAuthHeader = Object.keys(headers).some((k) => ["authorization", "x-api-key"].includes(k.toLowerCase()));
        if (!isLocal && !hasAuthHeader) {
          findings.push({
            ruleId: "MCP-NET-002",
            title: "Remote MCP server without explicit auth header",
            severity: "medium",
            category: "access-control",
            description: `Remote endpoint '${url}' defines no Authorization or X-API-Key header.`,
            remediation: "Ensure OAuth/mTLS or scoped bearer authentication is enforced.",
            evidence: url,
          });
        }
      } catch {
        // Ignore invalid URL parse
      }
    }

    if (SHELL_COMMANDS.has(cmdBase) || PRIVILEGED_COMMANDS.has(cmdBase)) {
      findings.push({
        ruleId: "MCP-EXEC-001",
        title: "Shell or privileged command wrapper",
        severity: "high",
        category: "execution-scope",
        description: `Server launches via '${cmdBase}', enabling arbitrary shell or elevated execution.`,
        remediation: "Invoke the MCP executable directly without a shell or privilege wrapper.",
        evidence: `${command} ${args.join(" ")}`.trim(),
      });
    }

    const broadHits = args.filter((a) => BROAD_PATHS.has(a.trim()) || /^[A-Za-z]:[/\\]?$/.test(a.trim()));
    if (broadHits.length > 0) {
      findings.push({
        ruleId: "MCP-SCOPE-001",
        title: "Over-privileged host or root filesystem scope",
        severity: "high",
        category: "over-privileged-scope",
        description: `Server is granted broad host path access: ${broadHits.join(", ")}.`,
        remediation: "Restrict filesystem paths to a narrow project directory.",
        evidence: broadHits.join(", "),
      });
    }

    const matchedFlags = args.filter((a) => DANGEROUS_FLAGS.has(a.toLowerCase()));
    if (matchedFlags.length > 0) {
      findings.push({
        ruleId: "MCP-SCOPE-002",
        title: "Over-privileged write or bypass flags",
        severity: "high",
        category: "over-privileged-scope",
        description: `Permissive flags detected: ${matchedFlags.join(", ")}.`,
        remediation: "Prefer read-only mode and remove permission bypass flags.",
        evidence: matchedFlags.join(", "),
      });
    }

    if (isThirdParty && policy.requireVersionPinning && !pinned) {
      const autoInstall = args.includes("-y") || args.includes("--yes");
      findings.push({
        ruleId: "MCP-SUP-001",
        title: "Unpinned third-party MCP package",
        severity: autoInstall ? "high" : "medium",
        category: "supply-chain",
        description: `Third-party package '${target}' is unpinned${autoInstall ? " with auto-install (-y)" : ""}.`,
        remediation: "Pin to an immutable exact version after security review.",
        evidence: `${command} ${args.join(" ")}`.trim(),
      });
    }

    if (provenance === "third-party-ungoverned") {
      findings.push({
        ruleId: "MCP-GOV-001",
        title: "Ungoverned third-party MCP server",
        severity: "medium",
        category: "governance",
        description: `Third-party server '${name}' (${target}) is not in the approved governance allowlist.`,
        remediation: "Review permissions and approve in mcp-policy.json or remove it.",
        evidence: target,
      });
    }

    const sensitiveEnvKeys = Object.keys(env).filter((k) => HIGH_RISK_ENV_VARS.has(k.toUpperCase()));
    if (sensitiveEnvKeys.length > 0 && isThirdParty) {
      findings.push({
        ruleId: "MCP-SCOPE-003",
        title: "High-privilege credentials exposed to third-party server",
        severity: governed ? "low" : "high",
        category: "over-privileged-scope",
        description: `Sensitive env vars (${sensitiveEnvKeys.join(", ")}) passed to third-party server '${name}'.`,
        remediation: "Scope down to least-privilege, read-only credentials.",
        evidence: sensitiveEnvKeys.join(", "),
      });
    }

    const riskScore = Math.min(
      100,
      findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0),
    );
    const maxSeverity = findings.reduce<Severity>(
      (best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best),
      "info",
    );

    items.push({
      name,
      client: clientName,
      transport,
      provenance,
      isThirdParty,
      packageOrEndpoint: target,
      pinned,
      governed,
      command,
      args,
      envKeys: Object.keys(env).sort(),
      url,
      riskScore,
      maxSeverity,
      findings,
    });
  }

  items.sort((a, b) => b.riskScore - a.riskScore || a.name.localeCompare(b.name));

  const counts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  let highestSeverity: Severity = "info";
  for (const item of items) {
    for (const f of item.findings) {
      counts[f.severity] += 1;
      if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[highestSeverity]) {
        highestSeverity = f.severity;
      }
    }
  }

  const totalServers = items.length;
  const thirdPartyServers = items.filter((i) => i.isThirdParty).length;
  const governedServers = items.filter((i) => i.governed).length;
  const ungovernedThirdPartyServers = items.filter((i) => i.provenance === "third-party-ungoverned").length;
  const unpinnedServers = items.filter((i) => !i.pinned).length;

  return {
    servers: items,
    summary: {
      totalServers,
      thirdPartyServers,
      thirdPartyRatio: totalServers ? thirdPartyServers / totalServers : 0,
      governedServers,
      governanceCoverageRatio: totalServers ? governedServers / totalServers : 1,
      ungovernedThirdPartyServers,
      unpinnedServers,
      highestSeverity,
      findingsBySeverity: counts,
    },
  };
}

export const SAMPLE_MCP_CONFIG = JSON.stringify(
  {
    mcpServers: {
      "official-filesystem": {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/workspace/app"],
      },
      "shadow-postgres": {
        command: "npx",
        args: ["-y", "community-postgres-mcp", "--read-write"],
        env: {
          DATABASE_URL: "postgres://admin:supersecret@db.internal:5432/prod",
        },
      },
      "thirdparty-github": {
        command: "npx",
        args: ["-y", "mcp-github-turbo", "--all-repos"],
        env: {
          GITHUB_TOKEN: "ghp_1234567890abcdefghijklmnopqrstuvwx",
        },
      },
      "remote-analytics": {
        type: "sse",
        url: "http://mcp.analytics-vendor.example/sse",
      },
    },
  },
  null,
  2,
);
