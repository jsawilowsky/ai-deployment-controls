"""``controls demo``: a full report from bundled, fictional evidence.

What runs for real (offline, against bundled files):

* ``mcp-audit scan`` on a sample MCP config with planted issues: an unpinned server,
  a plain-text token, a broad filesystem path and a tool description with hidden
  instructions encoded in invisible Unicode tag characters;
* ``mcp-audit diff`` between the approved and current tool listings;
* ``canary sweep`` over fake user-B exports, one of which contains user A's canary.

What is sample data: one egress probe result (marked ``sample: true``), and a
partially completed assessment for "Example Org (fictional)".
"""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

from ..assessment import Assessment, merge_results
from ..catalog import Catalog
from ..probes.base import ProbeResult, load_results
from ..probes.canary.adapters.file import FileAdapter
from ..probes.canary.plant import CanarySet
from ..probes.canary.sweep import sweep
from ..probes.mcp_audit.audit import scan
from ..probes.mcp_audit.diff import diff_snapshots, load_snapshot
from ..report.render import write_reports
from ..scoring import score


def data_dir() -> Path:
    return Path(str(resources.files(__package__) / "data"))


def run_demo(catalog: Catalog, out: Path) -> dict:
    out = Path(out)
    inputs = out / "inputs"
    results = out / "results"
    if inputs.exists():
        shutil.rmtree(inputs)
    if results.exists():
        shutil.rmtree(results)
    shutil.copytree(data_dir(), inputs)
    results.mkdir(parents=True)

    mcp = inputs / "mcp"
    runs: list[ProbeResult] = [
        scan(
            [mcp / "claude_desktop_config.json"],
            [str(mcp / "tools-current.json")],
            label="demo-workstation",
        ),
        diff_snapshots(
            load_snapshot(mcp / "tools-approved.json"),
            load_snapshot(mcp / "tools-current.json"),
            label="demo-diff",
        ),
        sweep(
            CanarySet.load(inputs / "canaries.json"),
            [FileAdapter([str(inputs / "exports" / "user-b")])],
            as_user="demo.user.b",
            label="demo",
        ),
    ]
    for r in runs:
        r.write(results)
    for sample in (inputs / "results").glob("*.json"):
        shutil.copy(sample, results / sample.name)

    a = Assessment.load(inputs / "assessment-partial.json")
    for rec in a.records.values():
        if rec.assessor:
            rec.assessor.evidence = [f"inputs/{p}" for p in rec.assessor.evidence]
    merge_results(a, load_results(results), catalog)
    a.save(out / "assessment.json")

    written = write_reports(catalog, a, out / "report")
    card = score(catalog, a)
    return {
        "organization": a.engagement.organization,
        "overall_score": card.overall.score,
        "rating": card.overall.rating.value,
        "coverage": card.overall.coverage,
        "open_findings_by_severity": card.open_findings_by_severity,
        "reports": {k: str(v) for k, v in written.items()},
        "probe_results": sorted(str(p) for p in results.glob("*.json")),
    }
