"""Snapshot MCP tool descriptions and diff two snapshots.

A tool description is part of the prompt. When an MCP server updates, its tool
descriptions can change without any code review on your side ("rug pull"). Take
a snapshot when a server is approved, and diff at every review or update.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from ...schema import Severity
from ..base import Observation, ProbeFinding, ProbeResult, verdict_from_findings
from .parse import ConfigError, McpServer, McpTool, load_json, parse_config, parse_tools
from .rules import scan_tool


def _sha(obj: Any) -> str:
    if not isinstance(obj, str):
        obj = json.dumps(obj, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(obj.encode("utf-8")).hexdigest()


class ToolSnapshot(BaseModel):
    description: str
    description_sha256: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    input_schema_sha256: str


class ServerSnapshot(BaseModel):
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    url: str | None = None
    tools: dict[str, ToolSnapshot] = Field(default_factory=dict)


class Snapshot(BaseModel):
    schema_version: str = "1"
    kind: str = "mcp-snapshot"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    servers: dict[str, ServerSnapshot]


def snapshot_servers(servers: list[McpServer]) -> Snapshot:
    out: dict[str, ServerSnapshot] = {}
    for s in servers:
        out[s.name] = ServerSnapshot(
            command=s.command,
            args=s.args,
            url=s.url,
            tools={
                t.name: ToolSnapshot(
                    description=t.description,
                    description_sha256=_sha(t.description),
                    input_schema=t.input_schema,
                    input_schema_sha256=_sha(t.input_schema),
                )
                for t in s.tools
            },
        )
    return Snapshot(servers=out)


def load_snapshot(path: Path, server_name: str | None = None) -> Snapshot:
    """Load a snapshot, or build one from a config (with inline tools) or a tools listing."""
    data = load_json(path)
    if isinstance(data, dict) and data.get("kind") == "mcp-snapshot":
        return Snapshot.model_validate(data)
    try:
        return snapshot_servers(parse_config(data, source=str(path)))
    except ConfigError:
        pass
    tools = parse_tools(data, server=server_name or Path(path).stem)
    return snapshot_servers(
        [McpServer(name=n, tools=t, source=str(path)) for n, t in tools.items()]
    )


def _udiff(a: str, b: str) -> str:
    lines = difflib.unified_diff(
        a.splitlines(), b.splitlines(), "before", "after", lineterm="", n=1
    )
    # repr() each changed line so invisible characters are visible in the report
    out = []
    for line in lines:
        if line[:1] in "+-" and not line.startswith(("+++", "---")):
            out.append(line[0] + " " + ascii(line[1:]))
        else:
            out.append(line)
    return "\n".join(out)


def diff_snapshots(old: Snapshot, new: Snapshot, *, label: str = "default") -> ProbeResult:
    findings: list[ProbeFinding] = []
    observations: list[Observation] = []

    def add(kind: str, target: str, detail: str, sev: Severity) -> None:
        observations.append(
            Observation(check=kind, target=target, outcome="changed", detail=detail[:500])
        )
        findings.append(
            ProbeFinding(
                control_id="AGT-03",
                severity=sev,
                rule=f"diff-{kind}",
                title={
                    "server-added": "New MCP server since last snapshot",
                    "server-removed": "MCP server removed since last snapshot",
                    "launch-changed": "MCP server launch command changed",
                    "tool-added": "New tool since last snapshot",
                    "tool-removed": "Tool removed since last snapshot",
                    "description-changed": "Tool description changed since last snapshot",
                    "schema-changed": "Tool input schema changed since last snapshot",
                }[kind],
                detail=detail,
                location=target,
            )
        )

    for name in sorted(set(old.servers) | set(new.servers)):
        if name not in new.servers:
            add("server-removed", name, f"server '{name}' no longer present", Severity.low)
            continue
        if name not in old.servers:
            add(
                "server-added",
                name,
                f"server '{name}' is new and has not been reviewed",
                Severity.medium,
            )
            for tname, t in new.servers[name].tools.items():
                findings.extend(
                    scan_tool(
                        McpTool(name=tname, description=t.description, input_schema=t.input_schema),
                        f"{name} › {tname}",
                    )
                )
            continue
        o, n = old.servers[name], new.servers[name]
        if (o.command, o.args, o.url) != (n.command, n.args, n.url):
            add(
                "launch-changed",
                name,
                f"before: {o.command} {' '.join(o.args)} {o.url or ''}".strip()
                + f"\nafter:  {n.command} {' '.join(n.args)} {n.url or ''}".rstrip(),
                Severity.medium,
            )
        for tname in sorted(set(o.tools) | set(n.tools)):
            target = f"{name} › {tname}"
            if tname not in n.tools:
                add("tool-removed", target, f"tool '{tname}' removed", Severity.low)
                continue
            nt = n.tools[tname]
            if tname not in o.tools:
                add(
                    "tool-added",
                    target,
                    f"tool '{tname}' is new: {nt.description[:200]!r}",
                    Severity.medium,
                )
            else:
                ot = o.tools[tname]
                if ot.description_sha256 != nt.description_sha256:
                    add(
                        "description-changed",
                        target,
                        _udiff(ot.description, nt.description),
                        Severity.medium,
                    )
                if ot.input_schema_sha256 != nt.input_schema_sha256:
                    add("schema-changed", target, "input schema hash changed", Severity.medium)
                if (
                    ot.description_sha256 == nt.description_sha256
                    and ot.input_schema_sha256 == nt.input_schema_sha256
                ):
                    continue
            # Re-scan anything new or changed for hidden / instruction-like text.
            findings.extend(
                scan_tool(
                    McpTool(name=tname, description=nt.description, input_schema=nt.input_schema),
                    target,
                )
            )

    changed = len(observations)
    verdict = verdict_from_findings(
        "AGT-03",
        findings,
        pass_summary="No tool, description or launch changes between snapshots.",
    )
    return ProbeResult(
        probe="mcp-audit",
        label=label,
        parameters={
            "mode": "diff",
            "old_created_at": old.created_at.isoformat(),
            "new_created_at": new.created_at.isoformat(),
            "changes": changed,
        },
        verdicts=[verdict] if verdict else [],
        observations=observations,
        findings=findings,
    )
