"""``summary.json``: the machine-readable result for downstream tools (for example a
governance board-pack generator). The schema is documented in
docs/summary-schema.md and published as JSON Schema in docs/summary.schema.json.

Versioning: ``schema_version`` follows MAJOR.MINOR. Minor versions only add
optional fields; consumers should ignore unknown fields.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from pydantic import BaseModel, Field

from .. import __version__
from ..assessment import Assessment
from ..catalog import Catalog
from ..probes.base import Confidence, Status
from ..schema import Domain, Severity, TestType
from ..scoring import Rating, Scorecard, is_open

SUMMARY_SCHEMA_VERSION = "1.0"


class ToolInfo(BaseModel):
    name: str = "ai-deployment-controls"
    version: str = __version__


class EngagementInfo(BaseModel):
    organization: str
    assessor: str
    scope: str
    assessment_date: date
    systems_in_scope: list[str]


class OverallInfo(BaseModel):
    score: float | None = Field(description="0-100 weighted score; null if nothing assessed")
    rating: Rating
    coverage: float = Field(description="Share of applicable controls assessed, 0-1")
    controls_total: int
    controls_assessed: int
    controls_not_applicable: int
    critical_failed: int


class DomainInfo(BaseModel):
    id: Domain
    title: str
    score: float | None
    rating: Rating
    coverage: float
    critical_failed: int
    open_findings: int


class RemediationInfo(BaseModel):
    rank: int
    control_id: str
    title: str
    severity: Severity
    status: Status
    points_recovered: float
    remediation: str


class Mappings(BaseModel):
    nist_ai_rmf: list[str]
    iso_42001: list[str]
    owasp_llm: list[str]


class FindingInfo(BaseModel):
    control_id: str
    title: str
    domain: Domain
    severity: Severity
    status: Status
    confidence: Confidence | None
    source: str = Field(description="assessor | probe")
    test_type: TestType
    failure_story: str
    summary: str
    evidence: list[str]
    remediation: str
    framework_mappings: Mappings


class ControlStatusInfo(BaseModel):
    control_id: str
    domain: Domain
    severity: Severity
    status: Status


class Summary(BaseModel):
    schema_version: str = SUMMARY_SCHEMA_VERSION
    generated_at: datetime
    tool: ToolInfo = Field(default_factory=ToolInfo)
    engagement: EngagementInfo
    contains_sample_data: bool
    overall: OverallInfo
    open_findings_by_severity: dict[str, int]
    domains: list[DomainInfo]
    top_remediations: list[RemediationInfo]
    findings: list[FindingInfo]
    controls: list[ControlStatusInfo]


def build_summary(catalog: Catalog, assessment: Assessment, card: Scorecard) -> Summary:
    eff = assessment.all_effective(catalog)
    e = assessment.engagement
    findings = []
    sev_order = list(Severity)
    ordered = sorted(
        catalog.controls,
        key=lambda c: (sev_order.index(c.severity), eff[c.id].status is not Status.fail, c.id),
    )
    for c in ordered:
        x = eff[c.id]
        if not is_open(x):
            continue
        evidence = list(x.evidence) + [
            f"{f.title} ({f.location})" if f.location else f.title for f in x.findings
        ]
        findings.append(
            FindingInfo(
                control_id=c.id,
                title=c.title,
                domain=c.domain,
                severity=c.severity,
                status=x.status,
                confidence=x.confidence,
                source=x.source,
                test_type=c.test_type,
                failure_story=c.failure_story,
                summary=x.summary,
                evidence=evidence,
                remediation=c.remediation.strip(),
                framework_mappings=Mappings(**c.framework_mappings.model_dump()),
            )
        )
    return Summary(
        generated_at=datetime.now(UTC),
        engagement=EngagementInfo(
            organization=e.organization,
            assessor=e.assessor,
            scope=e.scope,
            assessment_date=e.assessment_date,
            systems_in_scope=e.systems_in_scope,
        ),
        contains_sample_data=any(x.sample_data for x in eff.values()),
        overall=OverallInfo(
            **card.overall.model_dump(
                include={
                    "score",
                    "rating",
                    "coverage",
                    "controls_total",
                    "controls_assessed",
                    "controls_not_applicable",
                    "critical_failed",
                }
            )
        ),
        open_findings_by_severity=card.open_findings_by_severity,
        domains=[
            DomainInfo(
                id=d.domain,
                title=d.title,
                score=d.score,
                rating=d.rating,
                coverage=d.coverage,
                critical_failed=d.critical_failed,
                open_findings=d.open_findings,
            )
            for d in card.domains
        ],
        top_remediations=[
            RemediationInfo(
                rank=i,
                control_id=r.control_id,
                title=r.title,
                severity=r.severity,
                status=r.status,
                points_recovered=r.points_recovered,
                remediation=r.remediation,
            )
            for i, r in enumerate(card.top_remediations, 1)
        ],
        findings=findings,
        controls=[
            ControlStatusInfo(
                control_id=c.id, domain=c.domain, severity=c.severity, status=eff[c.id].status
            )
            for c in catalog.controls
        ],
    )


def json_schema() -> dict:
    schema = Summary.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://github.com/jsawilowsky/ai-deployment-controls/docs/summary.schema.json"
    return schema
