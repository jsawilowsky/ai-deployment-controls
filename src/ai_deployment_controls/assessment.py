"""The assessment file: engagement metadata plus one result per control.

``assessment.json`` is saved after every answer so an assessment can be
resumed. Probe results are merged in by probe key (``<probe>:<label>``): a newer
run of the same probe and label replaces the older one; results from different
probes on the same control combine, and the worst status wins.

Who decides a control's status:

* an assessor answer with an ``override_reason`` always wins;
* for automated controls, probe verdicts win over an assessor answer without a reason;
* for guided and document-review controls, the assessor's answer wins, and probe
  verdicts are shown as supporting evidence (a disagreement is flagged);
* with no assessor answer, the worst probe verdict is used.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from .catalog import Catalog
from .probes.base import (
    Confidence,
    ControlVerdict,
    ProbeFinding,
    ProbeResult,
    Status,
    worst,
)
from .schema import Control, Surface, TestType

ASSESSMENT_SCHEMA_VERSION = "1"


def _now() -> datetime:
    return datetime.now(UTC)


class Engagement(BaseModel):
    organization: str = "Unnamed organization"
    assessor: str = ""
    scope: str = ""
    assessment_date: date = Field(default_factory=lambda: _now().date())
    systems_in_scope: list[str] = Field(default_factory=list)
    surfaces: list[Surface] = Field(default_factory=lambda: list(Surface))


class AssessorAnswer(BaseModel):
    status: Status
    notes: str = ""
    evidence: list[str] = Field(default_factory=list)
    override_reason: str | None = None
    answered_at: datetime = Field(default_factory=_now)


class ProbeContribution(BaseModel):
    probe_key: str
    run_at: datetime
    sample: bool = False
    verdict: ControlVerdict | None = None
    findings: list[ProbeFinding] = Field(default_factory=list)


class ControlRecord(BaseModel):
    control_id: str
    assessor: AssessorAnswer | None = None
    probes: dict[str, ProbeContribution] = Field(default_factory=dict)


class Effective(BaseModel):
    """The resolved status of one control, as used for scoring and reporting."""

    control_id: str
    status: Status
    confidence: Confidence | None
    source: Literal["assessor", "probe", "none"]
    summary: str = ""
    notes: str = ""
    evidence: list[str] = Field(default_factory=list)
    findings: list[ProbeFinding] = Field(default_factory=list)
    probe_summaries: list[str] = Field(default_factory=list)
    override_reason: str | None = None
    conflict: str | None = None
    sample_data: bool = False


class Assessment(BaseModel):
    schema_version: str = ASSESSMENT_SCHEMA_VERSION
    engagement: Engagement = Field(default_factory=Engagement)
    records: dict[str, ControlRecord] = Field(default_factory=dict)
    imported_runs: list[str] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=_now)

    # ---------------------------------------------------------------- persistence
    @classmethod
    def load(cls, path: Path) -> Assessment:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))

    @classmethod
    def load_or_new(cls, path: Path) -> Assessment:
        return cls.load(path) if path.exists() else cls()

    def save(self, path: Path) -> None:
        self.updated_at = _now()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        tmp.replace(path)

    # ---------------------------------------------------------------- updates
    def record(self, control_id: str) -> ControlRecord:
        if control_id not in self.records:
            self.records[control_id] = ControlRecord(control_id=control_id)
        return self.records[control_id]

    def answer(
        self,
        control_id: str,
        status: Status,
        *,
        notes: str = "",
        evidence: list[str] | None = None,
        override_reason: str | None = None,
    ) -> None:
        self.record(control_id).assessor = AssessorAnswer(
            status=status,
            notes=notes,
            evidence=evidence or [],
            override_reason=override_reason or None,
        )

    def clear_answer(self, control_id: str) -> None:
        if control_id in self.records:
            self.records[control_id].assessor = None

    def merge_probe_result(self, result: ProbeResult, known_ids: set[str] | None = None) -> bool:
        """Merge one probe run. Returns False if this exact run was already merged
        or an equal-or-newer run of the same probe key is already present."""
        run_id = f"{result.key}@{result.run_at.isoformat()}"
        if run_id in self.imported_runs:
            return False
        control_ids = {v.control_id for v in result.verdicts} | {
            f.control_id for f in result.findings
        }
        if known_ids is not None:
            control_ids &= known_ids
        merged = False
        for cid in sorted(control_ids):
            rec = self.record(cid)
            existing = rec.probes.get(result.key)
            if existing and existing.run_at >= result.run_at:
                continue
            verdict = next((v for v in result.verdicts if v.control_id == cid), None)
            rec.probes[result.key] = ProbeContribution(
                probe_key=result.key,
                run_at=result.run_at,
                sample=result.sample,
                verdict=verdict,
                findings=[f for f in result.findings if f.control_id == cid],
            )
            merged = True
        self.imported_runs.append(run_id)
        return merged

    # ---------------------------------------------------------------- resolution
    def effective(self, control: Control) -> Effective:
        rec = self.records.get(control.id)
        if rec is None:
            return Effective(
                control_id=control.id, status=Status.not_assessed, confidence=None, source="none"
            )
        verdicts = [p.verdict for p in rec.probes.values() if p.verdict is not None]
        probe_worst = worst(verdicts)
        findings = [f for p in rec.probes.values() for f in p.findings]
        probe_summaries = [
            f"[{key}] {p.verdict.status.value}: {p.verdict.summary}"
            for key, p in sorted(rec.probes.items())
            if p.verdict is not None
        ]
        sample = any(p.sample for p in rec.probes.values())
        a = rec.assessor

        base = dict(
            control_id=control.id,
            findings=findings,
            probe_summaries=probe_summaries,
            sample_data=sample,
        )

        use_assessor = a is not None and (
            a.override_reason or probe_worst is None or control.test_type is not TestType.automated
        )
        if use_assessor:
            assert a is not None
            conflict = None
            if (
                probe_worst is not None
                and probe_worst.status != a.status
                and a.status in (Status.pass_, Status.partial, Status.fail)
            ):
                conflict = (
                    f"Assessor recorded {a.status.value}; probe reported "
                    f"{probe_worst.status.value}."
                )
            return Effective(
                **base,
                status=a.status,
                confidence=Confidence.definitive if a.status != Status.not_assessed else None,
                source="assessor",
                summary=a.notes,
                notes=a.notes,
                evidence=a.evidence,
                override_reason=a.override_reason,
                conflict=conflict,
            )
        if probe_worst is not None:
            return Effective(
                **base,
                status=probe_worst.status,
                confidence=probe_worst.confidence,
                source="probe",
                summary=probe_worst.summary,
                notes=a.notes if a else "",
                evidence=a.evidence if a else [],
            )
        return Effective(**base, status=Status.not_assessed, confidence=None, source="none")

    def all_effective(self, catalog: Catalog) -> dict[str, Effective]:
        return {c.id: self.effective(c) for c in catalog.controls}


def merge_results(assessment: Assessment, results: list[ProbeResult], catalog: Catalog) -> int:
    ids = set(catalog.by_id())
    return sum(1 for r in results if assessment.merge_probe_result(r, ids))
