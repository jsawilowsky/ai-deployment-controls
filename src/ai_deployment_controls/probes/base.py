"""Shared result types for all probes.

Every probe produces a :class:`ProbeResult`. Results are plain JSON files
(``results/<probe>-<label>-<timestamp>.json``) so they can be produced on one
machine (for example inside a locked-down container) and merged into the
assessment on another.
"""

from __future__ import annotations

import json
import re
import socket
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .. import __version__
from ..schema import Severity

RESULT_SCHEMA_VERSION = "1"


class Status(StrEnum):
    pass_ = "pass"
    partial = "partial"
    fail = "fail"
    na = "na"
    not_assessed = "not_assessed"


#: Lower is worse. Used to combine several verdicts on the same control.
STATUS_RANK = {Status.fail: 0, Status.partial: 1, Status.pass_: 2}


class Confidence(StrEnum):
    definitive = "definitive"
    limited = "limited"


class Observation(BaseModel):
    """One thing a probe tried, and what happened."""

    check: str
    target: str
    outcome: str
    detail: str = ""
    elapsed_ms: float | None = None


class ProbeFinding(BaseModel):
    """A specific issue a probe found, attached to a control."""

    control_id: str
    severity: Severity
    title: str
    detail: str = ""
    rule: str | None = None
    location: str | None = None


class ControlVerdict(BaseModel):
    control_id: str
    status: Status
    confidence: Confidence
    summary: str


class ProbeResult(BaseModel):
    schema_version: str = RESULT_SCHEMA_VERSION
    probe: str
    label: str = "default"
    run_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    host: str = Field(default_factory=socket.gethostname)
    tool_version: str = __version__
    sample: bool = False
    parameters: dict[str, Any] = Field(default_factory=dict)
    verdicts: list[ControlVerdict] = Field(default_factory=list)
    observations: list[Observation] = Field(default_factory=list)
    findings: list[ProbeFinding] = Field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.probe}:{self.label}"

    def write(self, out_dir: Path) -> Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = self.run_at.strftime("%Y%m%dT%H%M%SZ")
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "-", self.label)
        path = out_dir / f"{self.probe}-{safe_label}-{stamp}.json"
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        return path


def load_results(directory: Path) -> list[ProbeResult]:
    """Load every probe result JSON in a directory (non-recursive), oldest first."""
    results: list[ProbeResult] = []
    if not directory.is_dir():
        return results
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and "probe" in data and "verdicts" in data:
            results.append(ProbeResult.model_validate(data))
    results.sort(key=lambda r: r.run_at)
    return results


def worst(verdicts: list[ControlVerdict]) -> ControlVerdict | None:
    scored = [v for v in verdicts if v.status in STATUS_RANK]
    if not scored:
        return None
    return min(scored, key=lambda v: STATUS_RANK[v.status])


def verdict_from_findings(
    control_id: str,
    findings: list[ProbeFinding],
    *,
    pass_summary: str | None,
    pass_confidence: Confidence = Confidence.limited,
) -> ControlVerdict | None:
    """Turn findings for one control into a verdict.

    critical/high findings -> fail; medium -> partial; low findings are advisory and
    do not change status. With no blocking findings, return a pass only when
    ``pass_summary`` is given (the probe can actually judge the control).
    """
    mine = [f for f in findings if f.control_id == control_id]
    blocking = [f for f in mine if f.severity in (Severity.critical, Severity.high)]
    medium = [f for f in mine if f.severity is Severity.medium]
    if blocking:
        return ControlVerdict(
            control_id=control_id,
            status=Status.fail,
            confidence=Confidence.definitive,
            summary=f"{len(blocking)} critical/high finding(s): "
            + "; ".join(sorted({f.title for f in blocking})),
        )
    if medium:
        return ControlVerdict(
            control_id=control_id,
            status=Status.partial,
            confidence=Confidence.definitive,
            summary=f"{len(medium)} medium finding(s): "
            + "; ".join(sorted({f.title for f in medium})),
        )
    if pass_summary is None:
        return None
    return ControlVerdict(
        control_id=control_id,
        status=Status.pass_,
        confidence=pass_confidence,
        summary=pass_summary,
    )
