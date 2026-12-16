"""Command-line interface for Third-Party MCP Server Inventory & Risk Scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .models import Severity
from .reporters import format_json, format_markdown, format_table
from .scanner import load_policy, scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-risk-scanner",
        description="Inventory third-party MCP servers across client configs and flag over-privileged scopes.",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="MCP config files or directories to scan recursively.",
    )
    parser.add_argument(
        "--auto-discover",
        action="store_true",
        help="Also scan standard local OS MCP client paths (Claude Desktop, Cursor, VS Code, Windsurf, Claude Code).",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Optional governance policy JSON file defining approved packages, domains, and blocked packages.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "markdown"),
        default="table",
        help="Report output format (default: table).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path to write the formatted report.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="Exit with code 2 if any finding meets or exceeds this severity threshold.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target_paths = [Path(t) for t in args.targets]
    if not target_paths and not args.auto_discover:
        target_paths = [Path.cwd()]

    missing = [p for p in target_paths if not p.exists()]
    if missing:
        for m in missing:
            print(f"Error: target path does not exist: {m}", file=sys.stderr)
        return 1

    try:
        policy = load_policy(args.policy)
    except Exception as exc:
        print(f"Error loading policy file: {exc}", file=sys.stderr)
        return 1

    report = scan_paths(target_paths, policy=policy, auto_discover=args.auto_discover)

    if args.format == "json":
        output = format_json(report)
    elif args.format == "markdown":
        output = format_markdown(report)
    else:
        output = format_table(report)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    if args.fail_on != "none":
        threshold = Severity(args.fail_on)
        if report.summary.highest_severity.rank >= threshold.rank and any(
            srv.findings for srv in report.servers
        ):
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
