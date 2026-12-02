from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ai_deployment_controls.assessment import Assessment, merge_results
from ai_deployment_controls.probes.base import (
    Confidence,
    ControlVerdict,
    ProbeFinding,
    ProbeResult,
    Status,
    load_results,
)
from ai_deployment_controls.schema import Severity

T0 = datetime(2026, 11, 1, tzinfo=UTC)


def result(probe, cid, status, *, label="default", at=T0, finding=False):
    return ProbeResult(
        probe=probe,
        label=label,
        run_at=at,
        verdicts=[
            ControlVerdict(
                control_id=cid,
                status=status,
                confidence=Confidence.definitive,
                summary=f"{probe} says {status}",
            )
        ],
        findings=[ProbeFinding(control_id=cid, severity=Severity.high, title="x")]
        if finding
        else [],
    )


def test_probe_verdict_used_when_no_answer(catalog):
    a = Assessment()
    merge_results(a, [result("egress", "NET-01", Status.fail)], catalog)
    e = a.effective(catalog.get("NET-01"))
    assert e.status is Status.fail and e.source == "probe"


def test_probe_wins_for_automated_without_override(catalog):
    a = Assessment()
    a.answer("NET-01", Status.pass_)
    merge_results(a, [result("egress", "NET-01", Status.fail)], catalog)
    assert a.effective(catalog.get("NET-01")).status is Status.fail


def test_override_with_reason_wins(catalog):
    a = Assessment()
    merge_results(a, [result("egress", "NET-01", Status.fail)], catalog)
    a.answer("NET-01", Status.pass_, override_reason="Probe ran on the wrong subnet")
    e = a.effective(catalog.get("NET-01"))
    assert e.status is Status.pass_ and e.source == "assessor"
    assert e.override_reason
    assert e.conflict  # disagreement is still shown


def test_assessor_wins_for_guided_with_conflict_flag(catalog):
    a = Assessment()
    a.answer("IAM-06", Status.pass_)
    merge_results(a, [result("mcp-audit", "IAM-06", Status.fail, finding=True)], catalog)
    e = a.effective(catalog.get("IAM-06"))
    assert e.status is Status.pass_
    assert "probe reported fail" in e.conflict
    assert e.findings  # probe evidence still attached


def test_newer_run_same_key_replaces_older(catalog):
    a = Assessment()
    merge_results(a, [result("egress", "NET-01", Status.fail, at=T0)], catalog)
    merge_results(a, [result("egress", "NET-01", Status.pass_, at=T0 + timedelta(days=1))], catalog)
    assert a.effective(catalog.get("NET-01")).status is Status.pass_
    # an older run arriving later does not replace a newer one
    merge_results(a, [result("egress", "NET-01", Status.fail, at=T0 - timedelta(days=1))], catalog)
    assert a.effective(catalog.get("NET-01")).status is Status.pass_


def test_different_probes_worst_wins(catalog):
    a = Assessment()
    merge_results(
        a,
        [
            result("egress", "NET-01", Status.pass_, label="mcp-net"),
            result("egress", "NET-01", Status.fail, label="agent-runtime"),
        ],
        catalog,
    )
    e = a.effective(catalog.get("NET-01"))
    assert e.status is Status.fail
    assert len(e.probe_summaries) == 2


def test_merge_is_idempotent_and_ignores_unknown_controls(catalog):
    a = Assessment()
    r = result("egress", "NET-01", Status.fail)
    assert merge_results(a, [r, r], catalog) == 1
    assert merge_results(a, [result("egress", "XYZ-01", Status.fail)], catalog) == 0
    assert "XYZ-01" not in a.records


def test_save_load_roundtrip(tmp_path, catalog):
    p = tmp_path / "assessment.json"
    a = Assessment()
    a.engagement.organization = "Test Org"
    a.answer("GOV-01", Status.partial, notes="n", evidence=["e.pdf"])
    merge_results(a, [result("egress", "NET-01", Status.fail)], catalog)
    a.save(p)
    b = Assessment.load(p)
    assert b.engagement.organization == "Test Org"
    assert b.effective(catalog.get("GOV-01")).evidence == ["e.pdf"]
    assert b.effective(catalog.get("NET-01")).status is Status.fail


def test_load_results_reads_directory(tmp_path):
    result("egress", "NET-01", Status.fail).write(tmp_path)
    (tmp_path / "other.json").write_text('{"not": "a result"}')
    (tmp_path / "broken.json").write_text("{")
    loaded = load_results(tmp_path)
    assert len(loaded) == 1 and loaded[0].probe == "egress"
