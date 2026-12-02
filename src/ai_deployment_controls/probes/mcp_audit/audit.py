"""Turn rule findings into a ProbeResult with control verdicts."""

from __future__ import annotations

from pathlib import Path

from ..base import Observation, ProbeResult, verdict_from_findings
from .parse import McpServer, load_servers
from .rules import audit_servers


def scan(
    config_paths: list[Path],
    tool_specs: list[str] | None = None,
    *,
    label: str = "default",
) -> ProbeResult:
    servers = load_servers(config_paths, tool_specs)
    return scan_servers(
        servers, label=label, sources=[str(p) for p in config_paths], tool_specs=tool_specs or []
    )


def scan_servers(
    servers: list[McpServer],
    *,
    label: str = "default",
    sources: list[str] | None = None,
    tool_specs: list[str] | None = None,
) -> ProbeResult:
    findings = audit_servers(servers)
    observations = [
        Observation(
            check="mcp-server",
            target=s.name,
            outcome="flagged"
            if any(f.location and f"› {s.name}" in f.location for f in findings)
            else "clean",
            detail=f"{s.transport}; command={s.command or '-'}; {len(s.tools)} tool(s) listed",
        )
        for s in servers
    ]
    n_tools = sum(len(s.tools) for s in servers)
    verdicts = []
    agt03 = verdict_from_findings(
        "AGT-03",
        findings,
        pass_summary=(
            f"{len(servers)} server(s) and {n_tools} tool description(s) reviewed: all pinned, "
            "no hidden or instruction-like text. Covers only the configs supplied."
        ),
    )
    if agt03:
        verdicts.append(agt03)
    # IAM-06 is a guided control (scopes must be checked by a person); the static audit
    # can only show it failing, never passing.
    iam06 = verdict_from_findings("IAM-06", findings, pass_summary=None)
    if iam06:
        verdicts.append(iam06)
    return ProbeResult(
        probe="mcp-audit",
        label=label,
        parameters={
            "configs": sources or [],
            "tools": tool_specs or [],
            "servers": [s.name for s in servers],
        },
        verdicts=verdicts,
        observations=observations,
        findings=findings,
    )
