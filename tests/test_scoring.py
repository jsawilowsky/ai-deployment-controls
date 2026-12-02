from __future__ import annotations

from ai_deployment_controls.assessment import Assessment
from ai_deployment_controls.catalog import Catalog
from ai_deployment_controls.probes.base import Status
from ai_deployment_controls.schema import Control
from ai_deployment_controls.scoring import Rating, score

from .test_schema import make


def ctl(cid, domain, severity):
    return Control.model_validate(make(id=cid, domain=domain, severity=severity))


def small_catalog():
    return Catalog(
        [
            ctl("IAM-01", "identity", "critical"),  # 10
            ctl("IAM-02", "identity", "high"),  # 5
            ctl("IAM-03", "identity", "medium"),  # 2
            ctl("NET-01", "network", "low"),  # 1
            ctl("NET-02", "network", "high"),  # 5
        ]
    )


def test_nothing_assessed_is_unrated():
    card = score(small_catalog(), Assessment())
    assert card.overall.score is None
    assert card.overall.rating is Rating.unrated
    assert card.overall.coverage == 0
    assert card.top_remediations == []


def test_weighted_score_partial_and_na():
    a = Assessment()
    a.answer("IAM-01", Status.pass_)  # 10/10
    a.answer("IAM-02", Status.partial)  # 2.5/5
    a.answer("IAM-03", Status.fail)  # 0/2
    a.answer("NET-01", Status.na)  # excluded
    card = score(small_catalog(), a)
    assert card.overall.score == round(100 * 12.5 / 17, 1)
    # NET-02 not assessed; NET-01 N/A: 3 of 4 applicable assessed
    assert card.overall.coverage == 0.75
    assert card.overall.controls_not_applicable == 1
    ident = next(d for d in card.domains if d.domain.value == "identity")
    assert ident.score == card.overall.score
    net = next(d for d in card.domains if d.domain.value == "network")
    assert net.rating is Rating.unrated


def test_ratings_thresholds():
    a = Assessment()
    for cid in ("IAM-01", "IAM-02", "IAM-03", "NET-01", "NET-02"):
        a.answer(cid, Status.pass_)
    assert score(small_catalog(), a).overall.rating is Rating.green
    a.answer("NET-02", Status.fail)  # 18/23 = 78.3
    assert score(small_catalog(), a).overall.rating is Rating.amber


def test_critical_fail_caps_domain_red_and_overall_amber():
    cat = Catalog(
        [ctl("IAM-01", "identity", "critical")]
        + [ctl(f"IAM-{i:02d}", "identity", "critical") for i in range(2, 12)]
        + [ctl(f"NET-{i:02d}", "network", "critical") for i in range(1, 11)]
    )
    a = Assessment()
    for c in cat.controls:
        a.answer(c.id, Status.pass_)
    a.answer("IAM-01", Status.fail)
    card = score(cat, a)
    ident = next(d for d in card.domains if d.domain.value == "identity")
    assert ident.score > 90 and ident.rating is Rating.red
    assert card.overall.score > 90 and card.overall.rating is Rating.amber
    net = next(d for d in card.domains if d.domain.value == "network")
    assert net.rating is Rating.green


def test_top_remediations_ranked_by_weight_times_gap():
    a = Assessment()
    a.answer("IAM-01", Status.partial)  # 10 * .5 = 5
    a.answer("IAM-02", Status.fail)  # 5 * 1 = 5 (tie, lower severity)
    a.answer("IAM-03", Status.fail)  # 2
    a.answer("NET-01", Status.fail)  # 1
    a.answer("NET-02", Status.pass_)
    card = score(small_catalog(), a)
    order = [r.control_id for r in card.top_remediations]
    assert order == ["IAM-01", "IAM-02", "IAM-03", "NET-01"]
    total = 10 + 5 + 2 + 1 + 5
    assert card.top_remediations[0].points_recovered == round(100 * 5 / total, 1)
    # fixing the control raises the score by exactly the points recovered
    before = card.overall.score
    a.answer("IAM-03", Status.pass_)
    after = score(small_catalog(), a).overall.score
    assert round(after - before, 1) == card.top_remediations[2].points_recovered


def test_top_n_limit_and_open_counts():
    a = Assessment()
    for c in small_catalog().controls:
        a.answer(c.id, Status.fail)
    card = score(small_catalog(), a, top_n=2)
    assert len(card.top_remediations) == 2
    assert card.open_findings_by_severity == {"critical": 1, "high": 2, "medium": 1, "low": 1}


def test_demo_catalog_scores(catalog):
    a = Assessment()
    a.answer("IAM-01", Status.fail)
    card = score(catalog, a)
    assert card.overall.score == 0
    assert card.overall.critical_failed == 1
