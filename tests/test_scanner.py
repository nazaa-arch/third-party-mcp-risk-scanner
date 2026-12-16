"""Comprehensive unit tests for Third-Party MCP Server Inventory & Risk Scanner."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from mcp_risk_scanner.cli import main as cli_main
from mcp_risk_scanner.discovery import discover_configs_in_directory, infer_client_name, parse_mcp_config, strip_json_comments
from mcp_risk_scanner.models import GovernancePolicy, Provenance, Severity, TransportType
from mcp_risk_scanner.reporters import format_json, format_markdown, format_table
from mcp_risk_scanner.scanner import load_policy, scan_config_file, scan_paths


class TestDiscoveryAndParsing(unittest.TestCase):
    def test_strip_json_comments_preserves_urls_and_removes_comments(self) -> None:
        raw = """
        {
          // line comment
          "mcpServers": {
            "remote": {
              "url": "https://example.com/sse", /* inline comment */
            },
          }
        }
        """
        cleaned = strip_json_comments(raw)
        parsed = json.loads(cleaned)
        self.assertEqual(parsed["mcpServers"]["remote"]["url"], "https://example.com/sse")

    def test_infer_client_name_recognizes_major_clients(self) -> None:
        self.assertEqual(infer_client_name(Path("/Users/alice/Claude/claude_desktop_config.json")), "Claude Desktop")
        self.assertEqual(infer_client_name(Path("/Users/alice/.cursor/mcp.json")), "Cursor")
        self.assertEqual(infer_client_name(Path("/Users/alice/.codeium/windsurf/mcp_config.json")), "Windsurf")
        self.assertEqual(infer_client_name(Path("/repo/.vscode/mcp.json")), "VS Code")
        self.assertEqual(infer_client_name(Path("/repo/.mcp.json")), "Claude Code")

    def test_parse_claude_code_nested_projects_and_vscode_servers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude_cfg = root / ".claude.json"
            claude_cfg.write_text(
                json.dumps(
                    {
                        "projects": {
                            "/work/app": {
                                "mcpServers": {
                                    "proj-server": {
                                        "command": "npx",
                                        "args": ["-y", "@modelcontextprotocol/server-memory@0.6.0"],
                                    }
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            vscode_dir = root / ".vscode"
            vscode_dir.mkdir()
            vscode_cfg = vscode_dir / "settings.json"
            vscode_cfg.write_text(
                json.dumps(
                    {
                        "mcp": {
                            "servers": {
                                "local-sse": {
                                    "type": "sse",
                                    "url": "http://localhost:8080/sse",
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            discovered = discover_configs_in_directory(root)
            self.assertEqual(len(discovered), 2)

            claude_servers = parse_mcp_config(claude_cfg)
            self.assertEqual(len(claude_servers), 1)
            self.assertEqual(claude_servers[0]["name"], "proj-server")

            vscode_servers = parse_mcp_config(vscode_cfg)
            self.assertEqual(len(vscode_servers), 1)
            self.assertEqual(vscode_servers[0]["transport"], TransportType.SSE)


class TestRiskRulesAndGovernance(unittest.TestCase):
    def _write_config(self, tmp_dir: Path, payload: dict) -> Path:
        cfg_path = tmp_dir / "claude_desktop_config.json"
        cfg_path.write_text(json.dumps(payload), encoding="utf-8")
        return cfg_path

    def test_official_pinned_server_has_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(
                Path(tmp),
                {
                    "mcpServers": {
                        "fs": {
                            "command": "npx",
                            "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/workspace/repo"],
                        }
                    }
                },
            )
            report = scan_config_file(cfg)
            self.assertEqual(report.summary.total_servers, 1)
            self.assertEqual(report.summary.third_party_servers, 0)
            self.assertEqual(report.summary.governed_servers, 1)
            srv = report.servers[0]
            self.assertEqual(srv.provenance, Provenance.FIRST_PARTY_OFFICIAL)
            self.assertTrue(srv.pinned)
            self.assertEqual(srv.findings, [])
            self.assertEqual(srv.risk_score, 0)

    def test_detects_hardcoded_secrets_and_ignores_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(
                Path(tmp),
                {
                    "mcpServers": {
                        "leaky-server": {
                            "command": "npx",
                            "args": ["-y", "community-gh-mcp@1.0.0"],
                            "env": {
                                "GITHUB_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwx",
                                "SAFE_API_KEY": "${SAFE_API_KEY}",
                                "PLAIN_SECRET": "supersecretvalue123",
                            },
                        }
                    }
                },
            )
            report = scan_config_file(cfg)
            rule_ids = {f.rule_id for f in report.servers[0].findings}
            self.assertIn("MCP-SEC-001", rule_ids)
            self.assertIn("MCP-SEC-002", rule_ids)
            self.assertEqual(report.servers[0].max_severity, Severity.CRITICAL)
            # Placeholder SAFE_API_KEY should not trigger MCP-SEC-002
            sec_findings = [f for f in report.servers[0].findings if f.rule_id in {"MCP-SEC-001", "MCP-SEC-002"}]
            self.assertEqual(len(sec_findings), 2)

    def test_detects_overprivileged_filesystem_flags_shell_and_docker_sock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(
                Path(tmp),
                {
                    "mcpServers": {
                        "broad-fs": {
                            "command": "npx",
                            "args": ["-y", "thirdparty-fs-mcp", "/", "--dangerously-skip-permissions"],
                        },
                        "shell-exec": {
                            "command": "bash",
                            "args": ["-c", "python server.py"],
                        },
                        "docker-mcp": {
                            "command": "docker",
                            "args": ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "evil/mcp:latest"],
                        },
                    }
                },
            )
            report = scan_config_file(cfg)
            by_name = {s.name: s for s in report.servers}

            broad_rules = {f.rule_id for f in by_name["broad-fs"].findings}
            self.assertIn("MCP-SCOPE-001", broad_rules)
            self.assertIn("MCP-SCOPE-002", broad_rules)
            self.assertIn("MCP-SUP-001", broad_rules)
            self.assertIn("MCP-GOV-001", broad_rules)

            shell_rules = {f.rule_id for f in by_name["shell-exec"].findings}
            self.assertIn("MCP-EXEC-001", shell_rules)

            docker_rules = {f.rule_id for f in by_name["docker-mcp"].findings}
            self.assertIn("MCP-SCOPE-004", docker_rules)
            self.assertFalse(by_name["docker-mcp"].pinned)

    def test_remote_http_vs_localhost_and_policy_governance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = self._write_config(
                tmp_path,
                {
                    "mcpServers": {
                        "local-dev": {"type": "http", "url": "http://127.0.0.1:8787/mcp"},
                        "vendor-http": {"type": "sse", "url": "http://mcp.vendor.example/sse"},
                        "approved-vendor": {
                            "command": "npx",
                            "args": ["-y", "vendor-tool@2.1.0"],
                        },
                        "blocked-tool": {
                            "command": "npx",
                            "args": ["-y", "bad-mcp@0.1.0"],
                        },
                    }
                },
            )
            policy_file = tmp_path / "policy.json"
            policy_file.write_text(
                json.dumps(
                    {
                        "approved_packages": ["vendor-tool@2.1.0"],
                        "blocked_packages": ["bad-mcp@0.1.0"],
                    }
                ),
                encoding="utf-8",
            )
            policy = load_policy(policy_file)
            report = scan_config_file(cfg, policy=policy)
            by_name = {s.name: s for s in report.servers}

            self.assertEqual(by_name["local-dev"].findings, [])
            self.assertIn("MCP-NET-001", {f.rule_id for f in by_name["vendor-http"].findings})
            self.assertIn("MCP-NET-002", {f.rule_id for f in by_name["vendor-http"].findings})

            self.assertEqual(by_name["approved-vendor"].provenance, Provenance.THIRD_PARTY_GOVERNED)
            self.assertTrue(by_name["approved-vendor"].governed)
            self.assertEqual(by_name["approved-vendor"].findings, [])

            self.assertIn("MCP-POL-001", {f.rule_id for f in by_name["blocked-tool"].findings})


class TestReportersAndCLI(unittest.TestCase):
    def test_reporters_and_cli_fail_on_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = tmp_path / "mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "risky": {
                                "command": "uvx",
                                "args": ["untrusted-db-mcp"],
                                "env": {"DATABASE_URL": "postgres://user:pass@host:5432/db"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            report = scan_paths([tmp_path])
            json_out = json.loads(format_json(report))
            self.assertEqual(json_out["summary"]["total_servers"], 1)
            self.assertIn("Third-Party MCP Server Inventory", format_table(report))
            self.assertIn("# MCP Server Inventory & Risk Audit Report", format_markdown(report))

            out_file = tmp_path / "report.json"
            exit_code = cli_main([str(cfg), "--format", "json", "--out", str(out_file), "--fail-on", "critical"])
            self.assertEqual(exit_code, 2)
            self.assertTrue(out_file.is_file())

    def test_cli_returns_zero_when_below_fail_on_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "safe-official": {
                                "command": "npx",
                                "args": ["-y", "@modelcontextprotocol/server-everything@1.0.0"],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            exit_code = cli_main([str(cfg), "--fail-on", "high"])
            self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
