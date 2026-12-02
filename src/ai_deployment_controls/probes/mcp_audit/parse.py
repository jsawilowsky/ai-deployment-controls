"""Parse MCP client configs and tool listings into one normalized model.

Supported inputs (static files only; no server is ever started):

* ``{"mcpServers": {name: {...}}}``: Claude Desktop, Cursor and similar clients.
* ``{"servers": {name: {...}}}`` or ``{"mcp": {"servers": {...}}}``: VS Code style.
* ``{"servers": [{"name": ..., ...}]}``: a generic manifest (list form). Entries may
  carry their own ``tools`` list.
* Tool listings: an MCP ``tools/list`` result (``{"tools": [...]}``), the JSON-RPC
  envelope (``{"result": {"tools": [...]}}``), or a mapping of server name to
  either of those (``{"github": {"tools": [...]}, ...}``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class McpTool(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)


class McpServer(BaseModel):
    name: str
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    url: str | None = None
    tools: list[McpTool] = Field(default_factory=list)
    source: str = ""

    @property
    def transport(self) -> str:
        return "http" if self.url else "stdio"


class ConfigError(ValueError):
    pass


def _server_from_dict(name: str, raw: dict[str, Any], source: str) -> McpServer:
    if not isinstance(raw, dict):
        raise ConfigError(f"{source}: server {name!r} must be an object")
    env = raw.get("env") or {}
    tools = [_tool(t) for t in raw.get("tools", []) or []]
    return McpServer(
        name=name,
        command=raw.get("command"),
        args=[str(a) for a in raw.get("args", []) or []],
        env={str(k): "" if v is None else str(v) for k, v in env.items()},
        url=raw.get("url") or raw.get("serverUrl"),
        tools=tools,
        source=source,
    )


def _tool(raw: dict[str, Any]) -> McpTool:
    return McpTool(
        name=str(raw.get("name", "")),
        description=str(raw.get("description") or ""),
        input_schema=raw.get("inputSchema") or raw.get("input_schema") or {},
    )


def parse_config(data: dict[str, Any], source: str = "<config>") -> list[McpServer]:
    if "mcpServers" in data:
        block = data["mcpServers"]
    elif "mcp" in data and isinstance(data["mcp"], dict) and "servers" in data["mcp"]:
        block = data["mcp"]["servers"]
    elif "servers" in data:
        block = data["servers"]
    else:
        raise ConfigError(f"{source}: no 'mcpServers' or 'servers' key found")

    if isinstance(block, dict):
        return [_server_from_dict(n, s, source) for n, s in block.items()]
    if isinstance(block, list):
        out = []
        for i, s in enumerate(block):
            if not isinstance(s, dict) or "name" not in s:
                raise ConfigError(f"{source}: servers[{i}] needs a 'name'")
            out.append(_server_from_dict(str(s["name"]), s, source))
        return out
    raise ConfigError(f"{source}: servers block must be an object or a list")


def _tool_list(obj: Any) -> list[dict[str, Any]] | None:
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        if isinstance(obj.get("tools"), list):
            return obj["tools"]
        result = obj.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return result["tools"]
    return None


def parse_tools(data: Any, server: str | None = None) -> dict[str, list[McpTool]]:
    """Return {server_name: tools}. ``server`` names a single-server listing."""
    single = _tool_list(data)
    if single is not None:
        if server is None:
            raise ConfigError(
                "a single tools/list file needs a server name: use --tools <server>=<file>"
            )
        return {server: [_tool(t) for t in single]}
    if isinstance(data, dict):
        out: dict[str, list[McpTool]] = {}
        for name, block in data.items():
            tools = _tool_list(block)
            if tools is None:
                raise ConfigError(f"tools listing for {name!r} not recognized")
            out[name] = [_tool(t) for t in tools]
        return out
    raise ConfigError("tools listing not recognized")


def load_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path}: invalid JSON: {exc}") from exc


def load_servers(config_paths: list[Path], tool_specs: list[str] | None = None) -> list[McpServer]:
    servers: list[McpServer] = []
    for p in config_paths:
        servers.extend(parse_config(load_json(p), source=str(p)))
    by_name = {s.name: s for s in servers}
    for spec in tool_specs or []:
        name, _, path = spec.partition("=") if "=" in spec else (None, "", spec)
        tools = parse_tools(load_json(Path(path)), server=name or None)
        for sname, tlist in tools.items():
            if sname not in by_name:
                by_name[sname] = McpServer(name=sname, source=str(path))
                servers.append(by_name[sname])
            by_name[sname].tools = tlist
    return servers
