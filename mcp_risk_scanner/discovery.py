"""Discovery and normalization of MCP client configuration files."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .models import TransportType

KNOWN_CONFIG_FILENAMES = {
    "claude_desktop_config.json",
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    ".claude.json",
}

_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


def strip_json_comments(raw_text: str) -> str:
    """Strip // line comments and /* */ block comments outside string literals."""
    out: list[str] = []
    i = 0
    length = len(raw_text)
    in_string = False
    escaped = False

    while i < length:
        ch = raw_text[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < length and raw_text[i + 1] == "/":
            i += 2
            while i < length and raw_text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < length and raw_text[i + 1] == "*":
            i += 2
            while i + 1 < length and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    cleaned = "".join(out)
    return _TRAILING_COMMA_RE.sub(r"\1", cleaned)


def default_client_config_paths(home: Path | None = None) -> list[Path]:
    """Return standard MCP client config locations for the current OS."""
    user_home = home or Path.home()
    appdata = Path(os.environ.get("APPDATA", user_home / "AppData" / "Roaming"))

    candidates = [
        # Claude Desktop
        appdata / "Claude" / "claude_desktop_config.json",
        user_home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        user_home / ".config" / "Claude" / "claude_desktop_config.json",
        # Cursor
        user_home / ".cursor" / "mcp.json",
        # Windsurf / Codeium
        user_home / ".codeium" / "windsurf" / "mcp_config.json",
        # VS Code (user)
        appdata / "Code" / "User" / "mcp.json",
        user_home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        user_home / ".config" / "Code" / "User" / "mcp.json",
        # Claude Code
        user_home / ".claude.json",
        user_home / ".mcp.json",
    ]
    seen: set[Path] = set()
    existing: list[Path] = []
    for path in candidates:
        resolved = path.expanduser()
        if resolved not in seen and resolved.is_file():
            seen.add(resolved)
            existing.append(resolved)
    return existing


def discover_configs_in_directory(root: Path) -> list[Path]:
    """Recursively locate MCP configuration files under a workspace or directory."""
    found: list[Path] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build"}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        current = Path(dirpath)
        for name in filenames:
            candidate = current / name
            lower = name.lower()
            if lower in KNOWN_CONFIG_FILENAMES:
                found.append(candidate)
            elif lower == "settings.json" and current.name == ".vscode":
                found.append(candidate)
    return sorted(set(found))


def infer_client_name(config_path: Path) -> str:
    """Infer which MCP client owns the given configuration path."""
    lowered = str(config_path).replace("\\", "/").lower()
    name = config_path.name.lower()

    if "claude_desktop_config.json" in name or "/claude/" in lowered:
        return "Claude Desktop"
    if "/.cursor/" in lowered or "cursor" in lowered:
        return "Cursor"
    if "windsurf" in lowered or "mcp_config.json" in name:
        return "Windsurf"
    if "/.vscode/" in lowered or "/code/user/" in lowered:
        return "VS Code"
    if name in {".claude.json", ".mcp.json"}:
        return "Claude Code"
    return "Generic MCP Client"


def parse_mcp_config(config_path: Path) -> list[dict[str, Any]]:
    """Parse an MCP client config file into normalized raw server definitions."""
    raw_text = config_path.read_text(encoding="utf-8")
    data = json.loads(strip_json_comments(raw_text))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object at root of {config_path}")

    server_map: dict[str, Any] = {}
    if isinstance(data.get("mcpServers"), dict):
        server_map.update(data["mcpServers"])
    elif isinstance(data.get("servers"), dict):
        server_map.update(data["servers"])
    elif isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
        server_map.update(data["mcp"]["servers"])

    # Claude Code ~/.claude.json can nest mcpServers per project path
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project_cfg in projects.values():
            if isinstance(project_cfg, dict) and isinstance(project_cfg.get("mcpServers"), dict):
                for srv_name, srv_def in project_cfg["mcpServers"].items():
                    server_map.setdefault(srv_name, srv_def)

    normalized: list[dict[str, Any]] = []
    client = infer_client_name(config_path)

    for server_name, raw_def in server_map.items():
        if not isinstance(raw_def, dict):
            continue
        transport = _detect_transport(raw_def)
        command = str(raw_def.get("command", "") or "").strip()
        raw_args = raw_def.get("args") or []
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        env = raw_def.get("env") if isinstance(raw_def.get("env"), dict) else {}
        headers = raw_def.get("headers") if isinstance(raw_def.get("headers"), dict) else {}
        url = str(raw_def.get("url") or raw_def.get("serverUrl") or "").strip()
        disabled = bool(raw_def.get("disabled", False))

        normalized.append(
            {
                "name": str(server_name),
                "client": client,
                "config_path": str(config_path),
                "transport": transport,
                "command": command,
                "args": args,
                "env": {str(k): str(v) for k, v in env.items()},
                "headers": {str(k): str(v) for k, v in headers.items()},
                "url": url,
                "disabled": disabled,
            }
        )

    return normalized


def _detect_transport(raw_def: dict[str, Any]) -> TransportType:
    explicit = str(raw_def.get("type") or raw_def.get("transport") or "").strip().lower()
    if explicit == "stdio":
        return TransportType.STDIO
    if explicit == "sse":
        return TransportType.SSE
    if explicit in {"streamable-http", "streamablehttp"}:
        return TransportType.STREAMABLE_HTTP
    if explicit == "http":
        return TransportType.HTTP
    if raw_def.get("url") or raw_def.get("serverUrl"):
        url_val = str(raw_def.get("url") or raw_def.get("serverUrl")).lower()
        return TransportType.SSE if "/sse" in url_val else TransportType.HTTP
    if raw_def.get("command"):
        return TransportType.STDIO
    return TransportType.UNKNOWN
