"""Scoring.

* Each control has a weight from its severity: critical 10, high 5, medium 2, low 1.
* Status credit: pass 1, partial 0.5, fail 0. N/A and not-assessed are excluded from the
  score; not-assessed lowers *coverage*, which is always reported next to the score.
* Score = 100 x earned weight / assessed weight, overall and per domain.
* Rating: green >= 85, amber >= 65, red below 65. A failed critical control caps its
  domain at red and the overall rating at amber.
* Remediation priority = weight x gap (fail 1, partial 0.5). "Points recovered" is that
  priority as a share of all assessed weight: how much the overall score would rise if
  the control were fixed.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel

from .assessment import Assessment, Effective
from .catalog import Catalog
from .probes.base import Status
from .schema import DOMAIN_TITLE, Control, Domain, Severity

CREDIT = {Status.pass_: 1.0, Status.partial: 0.5, Status.fail: 0.0}
GREEN_AT = 85.0
AMBER_AT = 65.0


class Rating(StrEnum):
    green = "green"
    amber = "amber"
    red = "red"
    unrated = "unrated"


class Tally(BaseModel):
    score: float | None
    rating: Rating
    coverage: float
    controls_total: int
    controls_assessed: int
    controls_not_applicable: int
    critical_failed: int
    earned_weight: float
    assessed_weight: float


class DomainScore(Tally):
    domain: Domain
    title: str
    open_findings: int


class Remediation(BaseModel):
    control_id: str
    title: str
    severity: Severity
    status: Status
    priority: float
    points_recovered: float
    remediation: str


class Scorecard(BaseModel):
    overall: Tally
    domains: list[DomainScore]
    open_findings_by_severity: dict[str, int]
    top_remediations: list[Remediation]


def _rate(score: float | None, critical_failed: int, *, cap: Rating) -> Rating:
    if score is None:
        return Rating.unrated
    if score >= GREEN_AT:
        rating = Rating.green
    elif score >= AMBER_AT:
        rating = Rating.amber
    else:
        rating = Rating.red
    if critical_failed:
        order = [Rating.green, Rating.amber, Rating.red]
        rating = order[max(order.index(rating), order.index(cap))]
    return rating


def _tally(pairs: list[tuple[Control, Effective]], cap: Rating) -> Tally:
    total = len(pairs)
    na = sum(1 for _, e in pairs if e.status is Status.na)
    scored = [(c, e) for c, e in pairs if e.status in CREDIT]
    earned = sum(c.weight * CREDIT[e.status] for c, e in scored)
    possible = sum(c.weight for c, _ in scored)
    applicable = total - na
    crit_failed = sum(
        1 for c, e in scored if c.severity is Severity.critical and e.status is Status.fail
    )
    score = round(100 * earned / possible, 1) if possible else None
    return Tally(
        score=score,
        rating=_rate(score, crit_failed, cap=cap),
        coverage=round(len(scored) / applicable, 3) if applicable else 1.0,
        controls_total=total,
        controls_assessed=len(scored),
        controls_not_applicable=na,
        critical_failed=crit_failed,
        earned_weight=earned,
        assessed_weight=possible,
    )


def is_open(e: Effective) -> bool:
    return e.status in (Status.fail, Status.partial)


def score(catalog: Catalog, assessment: Assessment, top_n: int = 5) -> Scorecard:
    eff = assessment.all_effective(catalog)
    pairs = [(c, eff[c.id]) for c in catalog.controls]
    overall = _tally(pairs, cap=Rating.amber)

    domains: list[DomainScore] = []
    for d, controls in catalog.by_domain().items():
        dp = [(c, eff[c.id]) for c in controls]
        t = _tally(dp, cap=Rating.red)
        domains.append(
            DomainScore(
                **t.model_dump(),
                domain=d,
                title=DOMAIN_TITLE[d],
                open_findings=sum(1 for _, e in dp if is_open(e)),
            )
        )

    by_sev = {s.value: 0 for s in Severity}
    for c, e in pairs:
        if is_open(e):
            by_sev[c.severity.value] += 1

    total_weight = overall.assessed_weight or 1.0
    rem = []
    for c, e in pairs:
        if not is_open(e):
            continue
        priority = c.weight * (1 - CREDIT[e.status])
        rem.append(
            Remediation(
                control_id=c.id,
                title=c.title,
                severity=c.severity,
                status=e.status,
                priority=priority,
                points_recovered=round(100 * priority / total_weight, 1),
                remediation=c.remediation.strip(),
            )
        )
    sev_order = list(Severity)
    rem.sort(key=lambda r: (-r.priority, sev_order.index(r.severity), r.control_id))
    return Scorecard(
        overall=overall,
        domains=domains,
        open_findings_by_severity=by_sev,
        top_remediations=rem[:top_n],
    )
