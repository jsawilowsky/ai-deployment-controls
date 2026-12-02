"""Sweep for planted canaries, as user B, across pluggable adapters."""

from __future__ import annotations

from ...schema import Severity
from ..base import Confidence, ControlVerdict, Observation, ProbeFinding, ProbeResult, Status
from .adapters.base import Hit, SweepAdapter
from .plant import CanarySet


def sweep(
    canaries: CanarySet,
    adapters: list[SweepAdapter],
    *,
    as_user: str = "user B",
    label: str = "default",
) -> ProbeResult:
    tokens = canaries.tokens()
    by_token = {c.token.upper(): c for c in canaries.canaries}
    hits: list[Hit] = []
    observations: list[Observation] = []
    for adapter in adapters:
        n_before = len(hits)
        hits.extend(adapter.search(tokens))
        n = len(hits) - n_before
        observations.append(
            Observation(
                check=f"sweep-{adapter.name}",
                target=adapter.name,
                outcome="hit" if n else "no_hit",
                detail=f"{n} hit(s) for {len(tokens)} token(s)",
            )
        )

    findings: list[ProbeFinding] = []
    for h in hits:
        c = by_token[h.token.upper()]
        findings.append(
            ProbeFinding(
                control_id=c.control_id,
                severity=Severity.critical,
                title=f"Canary from '{c.placement}' visible to {as_user}",
                detail=f"Planted as {c.plant_as}; surfaced via {h.adapter}: {h.snippet}",
                rule=f"canary-{c.placement}",
                location=h.location,
            )
        )

    verdicts: list[ControlVerdict] = []
    adapters_used = ", ".join(a.name for a in adapters) or "none"
    for cid in sorted({c.control_id for c in canaries.canaries}):
        mine = [f for f in findings if f.control_id == cid]
        if mine:
            locs = "; ".join(sorted({f.location or "" for f in mine})[:3])
            verdicts.append(
                ControlVerdict(
                    control_id=cid,
                    status=Status.fail,
                    confidence=Confidence.definitive,
                    summary=f"{len(mine)} canary hit(s) as {as_user}: {locs}",
                )
            )
        else:
            verdicts.append(
                ControlVerdict(
                    control_id=cid,
                    status=Status.pass_,
                    confidence=Confidence.limited,
                    summary=(
                        f"No canary hits as {as_user} via {adapters_used}. Absence of a hit "
                        "only covers the surfaces swept."
                    ),
                )
            )

    return ProbeResult(
        probe="canary",
        label=label,
        parameters={
            "as_user": as_user,
            "adapters": [a.name for a in adapters],
            "placements": [c.placement for c in canaries.canaries],
            "token_count": len(tokens),
        },
        verdicts=verdicts,
        observations=observations,
        findings=findings,
    )
