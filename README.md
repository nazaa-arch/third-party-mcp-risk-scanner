# Third-Party MCP Server Inventory & Risk Scanner

[![CI](https://github.com/nazaa-arch/third-party-mcp-risk-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/third-party-mcp-risk-scanner/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency Python CLI and TypeScript/Next.js dashboard starter that audits Model Context Protocol (MCP) client configurations to inventory third-party MCP servers, measure governance coverage, and flag over-privileged scopes or credential leaks.

> **Why this matters:** Industry research from Harness reported that **61% of MCP servers originate from third parties while only 37% of organizations actively govern them** ([AIGovernance.com](https://aigovernance.com/news/only-37-of-firms-govern-mcp-connections-as-agent-incidents-hit-81)). Unreviewed MCP configurations frequently combine unpinned `npx -y` third-party packages, hardcoded API tokens, plaintext HTTP endpoints, and broad filesystem or database write scopes.

---

## Key Features

- **Multi-Client Config Discovery & Parsing**
  - Supports **Claude Desktop** (`claude_desktop_config.json`), **Cursor** (`~/.cursor/mcp.json`), **VS Code** (`mcp.json` / `.vscode/settings.json`), **Windsurf** (`mcp_config.json`), **Claude Code** (`.mcp.json` / `~/.claude.json`), and generic MCP JSON schemas (`mcpServers`, `servers`, `mcp.servers`).
  - Handles JSONC comments (`//`, `/* ... */`) and trailing commas.
- **Third-Party Provenance & Governance Coverage**
  - Classifies each server as `first-party-official`, `internal-approved`, `third-party-governed`, `third-party-ungoverned`, or `local-custom`.
  - Computes third-party share and governance coverage ratio across all scanned configs.
  - Supports organization allowlists, internal package scopes, approved remote domains, and blocked packages via `mcp-policy.json`.
- **Over-Privileged Scope & Security Rule Engine**
  - `MCP-SEC-001` / `MCP-SEC-002`: Detects hardcoded tokens/keys/DSNs in `env` or `headers` while ignoring safe placeholders (`${VAR}`, `op://...`, `<TOKEN>`).
  - `MCP-NET-001` / `MCP-NET-002`: Flags non-localhost plaintext `http://` remote MCP endpoints and missing auth headers.
  - `MCP-SCOPE-001` .. `MCP-SCOPE-004`: Flags root/home filesystem mounts (`/`, `~`, `C:\`), dangerous write/bypass flags (`--read-write`, `--dangerously-skip-permissions`, `--all-repos`), `docker.sock` mounts, and high-privilege env vars (`AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `KUBECONFIG`) exposed to third-party servers.
  - `MCP-EXEC-001`: Flags shell wrappers (`sh`, `bash`, `powershell`) and `sudo`.
  - `MCP-SUP-001`: Flags unpinned third-party packages (especially `npx -y <pkg>` without `@x.y.z`).
  - `MCP-GOV-001` / `MCP-POL-001`: Flags ungoverned third-party servers and explicitly blocked packages.
- **Multiple Output Formats & CI Gate**
  - Outputs terminal `table`, machine-readable `json`, or `markdown` audit reports, with `--fail-on <severity>` exit-code gating.
- **TypeScript + Next.js Interactive Dashboard**
  - Includes a mirrored TypeScript scanner (`src/lib/mcpRiskScanner.ts`) and Next.js App Router audit dashboard (`src/app/page.tsx`) for pasting and inspecting configs interactively.

---

## Architecture

```text
third-party-mcp-risk-scanner/
├── mcp_risk_scanner/          # Python stdlib-only core package & CLI
│   ├── __init__.py
│   ├── __main__.py            # `python -m mcp_risk_scanner` entrypoint
│   ├── cli.py                 # Argument parser, formats, --fail-on gate
│   ├── discovery.py           # OS config discovery & JSON/JSONC normalization
│   ├── models.py              # Dataclasses, enums, risk scoring
│   ├── reporters.py           # Table, JSON, and Markdown formatters
│   ├── rules.py               # Provenance classifier & risk rules
│   └── scanner.py             # Policy loader & scan orchestrator
├── src/                       # TypeScript + Next.js starter UI
│   ├── lib/mcpRiskScanner.ts  # TypeScript mirror of scanner & rule engine
│   └── app/
│       ├── globals.css
│       ├── layout.tsx
│       └── page.tsx           # Interactive MCP risk audit dashboard
├── examples/                  # Sample MCP client config & governance policy
├── tests/                     # Python unittest suite
├── package.json
├── tsconfig.json
└── pyproject.toml
```

---

## Installation

### Python CLI (Zero External Dependencies)

Requires **Python 3.10+**. No `pip install` needed.

```bash
git clone https://github.com/<your-org>/third-party-mcp-risk-scanner.git
cd third-party-mcp-risk-scanner
python -m mcp_risk_scanner --help
```

*(Optional editable install for the `mcp-risk-scanner` command: `pip install -e .`)*

### TypeScript / Next.js Dashboard (Optional)

Requires **Node.js 20+**.

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to paste an MCP config JSON and inspect findings in real time.

---

## Usage Examples

### 1. Audit the included sample configuration

```bash
python -m mcp_risk_scanner examples/claude_desktop_config.json
```

### 2. Audit with an organization governance policy

```bash
python -m mcp_risk_scanner examples/claude_desktop_config.json --policy examples/mcp-policy.json
```

### 3. Auto-discover local MCP clients (Claude Desktop, Cursor, VS Code, Windsurf, Claude Code)

```bash
python -m mcp_risk_scanner --auto-discover
```

### 4. Generate a Markdown or JSON report in CI/CD and fail on HIGH+ findings

```bash
python -m mcp_risk_scanner ./configs --format json --out mcp-audit-report.json --fail-on high
```

```bash
python -m mcp_risk_scanner ./configs --format markdown --out MCP_AUDIT.md
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
