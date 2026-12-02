"""Render reports: self-contained HTML, Markdown, CSV findings and summary.json."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, PackageLoader

from .. import __version__
from ..assessment import Assessment
from ..catalog import Catalog
from ..probes.base import Status
from ..schema import OWASP_LLM_2025, Severity
from ..scoring import Scorecard, is_open, score
from .summary import Summary, build_summary

FORMATS = ("html", "md", "csv", "json")

STATUS_LABEL = {
    Status.pass_: "Pass",
    Status.partial: "Partial",
    Status.fail: "Fail",
    Status.na: "N/A",
    Status.not_assessed: "Not assessed",
}


def _first_sentence(text: str) -> str:
    text = " ".join(text.split())
    m = re.search(r"(.+?[.!?])(\s|$)", text)
    return m.group(1) if m else text


def _owasp_label(x: str) -> str:
    name = OWASP_LLM_2025.get(x)
    return f"{x.split(':')[0]} {name}" if name else x


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x:.0f}"


def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("ai_deployment_controls.report", "templates"),
        autoescape=lambda name: bool(name) and name.endswith(".html.j2"),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["first_sentence"] = _first_sentence
    env.filters["owasp"] = _owasp_label
    env.filters["pct"] = _pct
    env.filters["status_label"] = lambda s: STATUS_LABEL[Status(s)]
    return env


@dataclass
class ReportContext:
    catalog: Catalog
    assessment: Assessment
    card: Scorecard
    summary: Summary

    def as_dict(self) -> dict:
        eff = self.assessment.all_effective(self.catalog)
        sev_order = list(Severity)
        findings = []
        for c in self.catalog.controls:
            e = eff[c.id]
            if is_open(e):
                findings.append({"control": c, "eff": e})
        findings.sort(
            key=lambda f: (
                sev_order.index(f["control"].severity),
                f["eff"].status is not Status.fail,
                f["control"].id,
            )
        )
        controls = [{"control": c, "eff": eff[c.id]} for c in self.catalog.controls]
        o = self.card.overall
        return {
            "version": __version__,
            "engagement": self.assessment.engagement,
            "generated_at": self.summary.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
            "overall": o,
            "applicable": o.controls_total - o.controls_not_applicable,
            "domains": self.card.domains,
            "open_by_sev": self.card.open_findings_by_severity,
            "top": self.card.top_remediations,
            "findings": findings,
            "controls": controls,
            "sample": self.summary.contains_sample_data,
            "failed_total": sum(1 for x in controls if x["eff"].status is Status.fail),
        }


def build_context(catalog: Catalog, assessment: Assessment) -> ReportContext:
    card = score(catalog, assessment)
    return ReportContext(catalog, assessment, card, build_summary(catalog, assessment, card))


def render_html(ctx: ReportContext) -> str:
    return _env().get_template("report.html.j2").render(**ctx.as_dict())


def render_markdown(ctx: ReportContext) -> str:
    return _env().get_template("report.md.j2").render(**ctx.as_dict())


CSV_COLUMNS = [
    "control_id",
    "domain",
    "title",
    "severity",
    "status",
    "confidence",
    "source",
    "summary",
    "evidence",
    "remediation",
    "nist_ai_rmf",
    "iso_42001",
    "owasp_llm",
    "owner",
    "due_date",
    "tracking_status",
]


def write_csv(ctx: ReportContext, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for f in ctx.summary.findings:
            w.writerow(
                {
                    "control_id": f.control_id,
                    "domain": f.domain.value,
                    "title": f.title,
                    "severity": f.severity.value,
                    "status": f.status.value,
                    "confidence": f.confidence.value if f.confidence else "",
                    "source": f.source,
                    "summary": f.summary,
                    "evidence": " | ".join(f.evidence),
                    "remediation": " ".join(f.remediation.split()),
                    "nist_ai_rmf": "; ".join(f.framework_mappings.nist_ai_rmf),
                    "iso_42001": "; ".join(f.framework_mappings.iso_42001),
                    "owasp_llm": "; ".join(f.framework_mappings.owasp_llm),
                    "owner": "",
                    "due_date": "",
                    "tracking_status": "open",
                }
            )


def write_reports(
    catalog: Catalog,
    assessment: Assessment,
    out_dir: Path,
    formats: tuple[str, ...] | list[str] = FORMATS,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = build_context(catalog, assessment)
    written: dict[str, Path] = {}
    if "html" in formats:
        p = out_dir / "report.html"
        p.write_text(render_html(ctx), encoding="utf-8")
        written["html"] = p
    if "md" in formats:
        p = out_dir / "report.md"
        p.write_text(render_markdown(ctx), encoding="utf-8")
        written["md"] = p
    if "csv" in formats:
        p = out_dir / "findings.csv"
        write_csv(ctx, p)
        written["csv"] = p
    if "json" in formats:
        p = out_dir / "summary.json"
        p.write_text(
            json.dumps(json.loads(ctx.summary.model_dump_json()), indent=2) + "\n",
            encoding="utf-8",
        )
        written["json"] = p
    return written
