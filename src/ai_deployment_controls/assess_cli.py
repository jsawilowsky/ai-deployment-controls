"""Interactive walkthrough for guided and document-review controls."""

from __future__ import annotations

import textwrap
from pathlib import Path

import typer

from .assessment import Assessment
from .catalog import Catalog
from .probes.base import Status
from .schema import DOMAIN_TITLE, Control, Domain, TestType

CHOICES = {
    "p": Status.pass_,
    "pass": Status.pass_,
    "f": Status.fail,
    "fail": Status.fail,
    "pa": Status.partial,
    "partial": Status.partial,
    "n": Status.na,
    "na": Status.na,
}
PROMPT = "Result [p]ass / [pa]rtial / [f]ail / [n]a / [s]kip / [q]uit"


def _wrap(text: str, indent: str = "  ") -> str:
    out = []
    for para in text.strip().splitlines():
        if not para.strip():
            out.append("")
            continue
        lead = len(para) - len(para.lstrip())
        out.append(
            textwrap.fill(
                para.strip(),
                width=96,
                initial_indent=indent + " " * lead,
                subsequent_indent=indent + " " * (lead + 3),
            )
        )
    return "\n".join(out)


def ensure_engagement(a: Assessment, interactive: bool) -> None:
    e = a.engagement
    if not interactive or e.organization != "Unnamed organization":
        return
    e.organization = typer.prompt("Organization", default=e.organization)
    e.assessor = typer.prompt("Assessor", default=e.assessor or "")
    e.scope = typer.prompt("Scope (one line)", default=e.scope or "")
    systems = typer.prompt("Systems in scope (comma-separated)", default="")
    e.systems_in_scope = [s.strip() for s in systems.split(",") if s.strip()]


def select_controls(
    catalog: Catalog,
    a: Assessment,
    *,
    domain: Domain | None,
    control_ids: list[str] | None,
    include_answered: bool,
) -> list[Control]:
    out = []
    for c in catalog.controls:
        if control_ids:
            if c.id in control_ids:
                out.append(c)
            continue
        if domain and c.domain is not domain:
            continue
        eff = a.effective(c)
        if not include_answered and eff.status is not Status.not_assessed:
            continue
        out.append(c)
    return out


def show_control(c: Control, a: Assessment, idx: int, total: int) -> None:
    eff = a.effective(c)
    typer.secho(f"\n[{idx}/{total}] {c.id}  {c.title}", bold=True)
    typer.echo(
        f"  {DOMAIN_TITLE[c.domain]} · severity {c.severity.value} · "
        f"{c.test_type.value.replace('_', ' ')}"
    )
    typer.secho(f"  Why it matters: {c.failure_story}", fg=typer.colors.YELLOW)
    typer.echo("\n  Test procedure:")
    typer.echo(_wrap(c.test_procedure, "    "))
    typer.echo("\n  Evidence required:")
    for ev in c.evidence_required:
        typer.echo(f"    - {ev}")
    if eff.probe_summaries:
        typer.echo("\n  Probe results already merged:")
        for s in eff.probe_summaries:
            typer.echo(f"    {s}")
    if eff.status is not Status.not_assessed:
        typer.echo(f"\n  Current status: {eff.status.value} (from {eff.source})")


def walk(
    catalog: Catalog,
    a: Assessment,
    path: Path,
    controls: list[Control],
) -> tuple[int, bool]:
    """Ask about each control; save after every answer. Returns (answered, quit_early)."""
    answered = 0
    for i, c in enumerate(controls, 1):
        show_control(c, a, i, len(controls))
        while True:
            raw = typer.prompt(PROMPT, default="s").strip().lower()
            if raw in ("q", "quit"):
                return answered, True
            if raw in ("s", "skip"):
                break
            status = CHOICES.get(raw)
            if status is None:
                typer.echo("  Please enter p, pa, f, n, s or q.")
                continue
            eff = a.effective(c)
            override = None
            if c.test_type is TestType.automated and eff.source == "probe" and eff.status != status:
                override = typer.prompt(
                    f"  The probe reported {eff.status.value}. Reason for overriding it"
                ).strip()
                if not override:
                    typer.echo("  An override needs a reason; answer not recorded.")
                    continue
            notes = typer.prompt("  Notes", default="", show_default=False)
            ev_raw = typer.prompt(
                "  Evidence file paths (comma-separated)", default="", show_default=False
            )
            evidence = [p.strip() for p in ev_raw.split(",") if p.strip()]
            missing = [p for p in evidence if not Path(p).exists()]
            if missing:
                typer.secho(
                    f"  Note: not found on disk (recorded anyway): {', '.join(missing)}",
                    fg=typer.colors.YELLOW,
                )
            a.answer(c.id, status, notes=notes, evidence=evidence, override_reason=override)
            a.save(path)
            answered += 1
            break
    return answered, False
