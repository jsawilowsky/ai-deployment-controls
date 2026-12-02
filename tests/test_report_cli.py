from __future__ import annotations

import csv
import json
import re
import time

from typer.testing import CliRunner

from ai_deployment_controls.assessment import Assessment
from ai_deployment_controls.cli import app
from ai_deployment_controls.probes.base import Status
from ai_deployment_controls.report.render import CSV_COLUMNS, write_reports
from ai_deployment_controls.report.summary import Summary, json_schema

from .conftest import ROOT

runner = CliRunner()


def test_reports_written_and_self_contained(tmp_path, catalog):
    a = Assessment()
    a.engagement.organization = "Test <Org>"
    a.answer("IAM-01", Status.fail, notes="shared account", evidence=["ev/log.txt"])
    a.answer("GOV-01", Status.pass_)
    out = write_reports(catalog, a, tmp_path)
    assert set(out) == {"html", "md", "csv", "json"}
    html = out["html"].read_text()
    assert "Test &lt;Org&gt;" in html  # escaped
    # self-contained: no external scripts, styles, images or fonts
    assert not re.search(r'(src|href)\s*=\s*"(https?:)?//', html)
    assert "@import" not in html
    md = out["md"].read_text()
    assert "Test <Org>" in md and "&amp;" not in md
    assert "IAM-01" in md


def test_csv_and_summary(tmp_path, catalog):
    a = Assessment()
    a.answer("IAM-01", Status.fail)
    a.answer("AUD-02", Status.partial)
    out = write_reports(catalog, a, tmp_path)
    rows = list(csv.DictReader(out["csv"].open()))
    assert list(rows[0].keys()) == CSV_COLUMNS
    assert [r["control_id"] for r in rows] == ["IAM-01", "AUD-02"]
    data = json.loads(out["json"].read_text())
    s = Summary.model_validate(data)
    assert s.overall.controls_total == len(catalog.controls)
    assert s.top_remediations[0].control_id == "IAM-01"
    assert s.findings[0].framework_mappings.owasp_llm


def test_published_json_schema_is_current():
    published = json.loads((ROOT / "docs" / "summary.schema.json").read_text())
    assert published == json_schema(), "run: python scripts/export_schema.py"


def test_demo_end_to_end(tmp_path):
    start = time.monotonic()
    res = runner.invoke(app, ["demo", "--out", str(tmp_path / "demo")])
    assert res.exit_code == 0, res.output
    assert time.monotonic() - start < 60
    report = tmp_path / "demo" / "report"
    for name in ("report.html", "report.md", "findings.csv", "summary.json"):
        assert (report / name).exists()
    s = Summary.model_validate_json((report / "summary.json").read_text())
    assert s.contains_sample_data
    status = {c.control_id: c.status for c in s.controls}
    assert status["IAM-02"] is Status.fail  # canary hit in fake logs
    assert status["IAM-03"] is Status.pass_  # restricted doc not leaked
    assert status["AGT-03"] is Status.fail  # unpinned + hidden instructions
    assert status["IAM-06"] is Status.fail  # broad path + plain-text token
    assert status["NET-01"] is Status.fail  # sample egress result
    assert status["AGT-04"] is Status.not_assessed
    html = (report / "report.html").read_text()
    assert "Hidden instructions in tool description" in html
    # running twice is safe
    assert runner.invoke(app, ["demo", "--out", str(tmp_path / "demo")]).exit_code == 0


def test_validate_and_catalog_check():
    res = runner.invoke(app, ["validate"])
    assert res.exit_code == 0 and "OK:" in res.output
    res = runner.invoke(app, ["catalog", "--readme", str(ROOT / "README.md"), "--check"])
    assert res.exit_code == 0, res.output


def test_record_then_report(tmp_path):
    a = tmp_path / "assessment.json"
    res = runner.invoke(
        app, ["record", "GOV-01", "--status", "partial", "--notes", "n", "-a", str(a)]
    )
    assert res.exit_code == 0, res.output
    res = runner.invoke(app, ["record", "NOPE-01", "--status", "pass", "-a", str(a)])
    assert res.exit_code == 2
    res = runner.invoke(
        app,
        [
            "report",
            "-a",
            str(a),
            "--results",
            str(tmp_path / "none"),
            "--out",
            str(tmp_path / "r"),
            "--format",
            "json",
        ],
    )
    assert res.exit_code == 0, res.output
    s = json.loads((tmp_path / "r" / "summary.json").read_text())
    assert s["findings"][0]["control_id"] == "GOV-01"


def test_interactive_assess_resumes(tmp_path):
    a = tmp_path / "assessment.json"
    # engagement prompts, then: GOV-01 partial with notes, then quit
    answers = "Acme Test\nA. Assessor\nChat pilot\nchat-bot\npa\nmissing tiers\n\nq\n"
    res = runner.invoke(
        app,
        ["assess", "-a", str(a), "--domain", "governance", "--results", str(tmp_path / "r")],
        input=answers,
    )
    assert res.exit_code == 0, res.output
    saved = Assessment.load(a)
    assert saved.engagement.organization == "Acme Test"
    assert saved.records["GOV-01"].assessor.status is Status.partial
    # second run resumes at the next unanswered control
    res = runner.invoke(
        app,
        ["assess", "-a", str(a), "--domain", "governance", "--results", str(tmp_path / "r")],
        input="f\n\n\nq\n",
    )
    assert res.exit_code == 0, res.output
    assert "GOV-02" in res.output.split("[1/")[1][:30]
    assert Assessment.load(a).records["GOV-02"].assessor.status is Status.fail


def test_mcp_cli_exit_codes(tmp_path, mcp_fixture):
    res = runner.invoke(
        app, ["mcp-audit", "scan", str(mcp_fixture("clean.json")), "--out", str(tmp_path)]
    )
    assert res.exit_code == 0, res.output
    res = runner.invoke(
        app, ["mcp-audit", "scan", str(mcp_fixture("unpinned.json")), "--out", str(tmp_path)]
    )
    assert res.exit_code == 1
    snap = tmp_path / "snap.json"
    res = runner.invoke(
        app,
        ["mcp-audit", "snapshot", str(mcp_fixture("generic_manifest.json")), "--out", str(snap)],
    )
    assert res.exit_code == 0 and snap.exists()
    res = runner.invoke(app, ["mcp-audit", "diff", str(snap), str(snap), "--out", str(tmp_path)])
    assert res.exit_code == 0, res.output


def test_canary_cli(tmp_path):
    c = tmp_path / "canaries.json"
    res = runner.invoke(app, ["canary", "plant", "--out", str(c)])
    assert res.exit_code == 0 and c.exists()
    assert runner.invoke(app, ["canary", "plant", "--out", str(c)]).exit_code == 2  # no overwrite
    token = json.loads(c.read_text())["canaries"][0]["token"]
    (tmp_path / "exp").mkdir()
    (tmp_path / "exp" / "a.txt").write_text(token)
    res = runner.invoke(
        app,
        [
            "canary",
            "sweep",
            "--canaries",
            str(c),
            "--files",
            str(tmp_path / "exp"),
            "--out",
            str(tmp_path / "res"),
        ],
    )
    assert res.exit_code == 1 and "FAIL" in res.output
