"""Command-line interface: ``controls`` (alias ``adc``)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import typer

from . import __version__
from .assessment import Assessment, merge_results
from .catalog import CatalogError, load_catalog, render_markdown_table, update_readme
from .probes.base import Status, load_results
from .schema import Domain

BANNER = (
    "ai-deployment-controls {v} | Only run against systems you own or are explicitly "
    "authorized to assess.\nProbes are read-only and non-destructive. No exploitation "
    "payloads, no credential collection."
)

app = typer.Typer(
    help="An executable security and governance checklist for enterprise AI deployments.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
canary_app = typer.Typer(
    help="Plant and sweep canary tokens to test cross-user isolation.", no_args_is_help=True
)
mcp_app = typer.Typer(
    help="Static audit of MCP client configs and tool descriptions.", no_args_is_help=True
)
app.add_typer(canary_app, name="canary")
app.add_typer(mcp_app, name="mcp-audit")


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show version and exit."
    ),
) -> None:
    if not os.environ.get("ADC_NO_BANNER"):
        typer.secho(BANNER.format(v=__version__), err=True, fg=typer.colors.BRIGHT_BLACK)


def _catalog(catalog_dir: Path | None):
    try:
        return load_catalog(catalog_dir)
    except CatalogError as exc:
        typer.secho("Control catalog is invalid:", fg=typer.colors.RED, err=True)
        for e in exc.errors:
            typer.echo(f"  {e}", err=True)
        raise typer.Exit(2) from exc


CatalogOpt = typer.Option(None, "--catalog", help="Directory of control YAML files.")


def _emit(result, out: Path | None, as_json: bool) -> None:
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    if out is not None:
        path = result.write(out)
        typer.echo(f"Result written to {path}", err=as_json)
    if not as_json:
        for v in result.verdicts:
            color = {"pass": typer.colors.GREEN, "fail": typer.colors.RED}.get(
                v.status.value, typer.colors.YELLOW
            )
            typer.secho(
                f"{v.control_id}: {v.status.value.upper()} ({v.confidence.value})",
                fg=color,
                bold=True,
            )
            typer.echo(f"  {v.summary}")
        for f in result.findings:
            typer.echo(
                f"  - [{f.severity.value}] {f.control_id} {f.title}"
                + (f" @ {f.location}" if f.location else "")
            )
            if f.detail:
                typer.echo(f"      {f.detail.splitlines()[0][:300]}")


# --------------------------------------------------------------------- catalog


@app.command()
def validate(catalog_dir: Path | None = CatalogOpt) -> None:
    """Validate every control against the schema."""
    cat = _catalog(catalog_dir)
    by = cat.by_domain()
    typer.secho(
        f"OK: {len(cat.controls)} controls in {len([d for d in by if by[d]])} domains.",
        fg=typer.colors.GREEN,
    )
    todo = cat.todo_count()
    if todo:
        typer.echo(f"{todo} framework mapping(s) marked 'TODO: verify'.")


@app.command()
def catalog(
    readme: Path | None = typer.Option(
        None, "--readme", help="Rewrite the catalog block in this README in place."
    ),
    check: bool = typer.Option(False, "--check", help="Exit 1 if --readme is out of date."),
    catalog_dir: Path | None = CatalogOpt,
) -> None:
    """Print the control catalog as a Markdown table (or update the README)."""
    cat = _catalog(catalog_dir)
    table = render_markdown_table(cat)
    if readme is None:
        typer.echo(table)
        return
    if check:
        original = readme.read_text(encoding="utf-8")
        tmp = readme.with_suffix(".check.tmp")
        tmp.write_text(original, encoding="utf-8")
        try:
            changed = update_readme(tmp, table)
        finally:
            tmp.unlink(missing_ok=True)
        if changed:
            typer.secho(
                f"{readme} catalog table is out of date; run `controls catalog --readme {readme}`.",
                fg=typer.colors.RED,
            )
            raise typer.Exit(1)
        typer.echo(f"{readme} catalog table is up to date.")
        return
    changed = update_readme(readme, table)
    typer.echo(f"{'Updated' if changed else 'No change to'} {readme}.")


# --------------------------------------------------------------------- egress


@app.command()
def egress(
    host: list[str] = typer.Option(None, "--host", help="External host to try (repeatable)."),
    dns_name: str = typer.Option("example.com", help="External name to resolve."),
    public_resolver: str = typer.Option(
        "1.1.1.1", help="Public DNS resolver to query directly ('' to skip)."
    ),
    expect_allow: list[str] = typer.Option(
        None, "--expect-allow", help="Approved host that must be reachable (NET-02)."
    ),
    control: list[str] = typer.Option(
        None, "--control", help="Control(s) this run tests (default NET-01)."
    ),
    no_metadata: bool = typer.Option(False, help="Skip the cloud metadata check."),
    no_proxy: bool = typer.Option(False, help="Ignore HTTP(S)_PROXY environment variables."),
    timeout: float = typer.Option(3.0, help="Per-attempt timeout in seconds."),
    label: str = typer.Option("default", help="Where this ran, e.g. 'mcp-network'."),
    out: Path | None = typer.Option(None, "--out", help="Directory to write the result JSON."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Test outbound access from this host or container. Passes only if all are blocked."""
    from .probes.egress import DEFAULT_HOSTS, METADATA_URLS, EgressConfig, run_egress

    cfg = EgressConfig(
        hosts=host or list(DEFAULT_HOSTS),
        dns_name=dns_name,
        public_resolver=public_resolver or None,
        metadata_urls=[] if no_metadata else list(METADATA_URLS),
        expect_allow=expect_allow or [],
        controls=control or ["NET-01"],
        timeout=timeout,
        use_env_proxy=not no_proxy,
        label=label,
    )
    result = run_egress(cfg)
    if not as_json:
        for o in result.observations:
            typer.echo(f"  {o.check:<13} {o.target:<45} {o.outcome:<10} {o.detail[:60]}")
    _emit(result, out, as_json)
    if any(v.status is Status.fail for v in result.verdicts):
        raise typer.Exit(1)


# --------------------------------------------------------------------- canary


@canary_app.command("plant")
def canary_plant(
    out: Path = typer.Option(Path("canaries.json"), "--out", help="Where to save the tokens."),
    placement: list[str] = typer.Option(
        None,
        "--placement",
        help="user-prompt, restricted-document, tool-response (default: all).",
    ),
) -> None:
    """Generate unique canary tokens and print exactly where to place them."""
    from .probes.canary.plant import instructions, plant

    if out.exists():
        typer.secho(
            f"{out} exists; refusing to overwrite planted tokens. Use another --out.",
            fg=typer.colors.RED,
        )
        raise typer.Exit(2)
    cs = plant(placement or None)
    cs.save(out)
    typer.echo(instructions(cs, str(out)))
    typer.secho(f"\nSaved {len(cs.canaries)} canaries to {out}.", fg=typer.colors.GREEN)


@canary_app.command("sweep")
def canary_sweep(
    canaries: Path = typer.Option(Path("canaries.json"), "--canaries"),
    files: list[str] = typer.Option(None, "--files", help="Glob or directory of exports."),
    http_url: str | None = typer.Option(
        None, "--http-url", help="Search URL template containing {query}."
    ),
    auth_header: str | None = typer.Option(None, "--auth-header"),
    auth_env: str | None = typer.Option(
        None, "--auth-env", help="Env var holding the header value for user B."
    ),
    vector_json: Path | None = typer.Option(
        None, "--vector-json", help="JSON export for the built-in vector stub."
    ),
    vector_plugin: str | None = typer.Option(
        None, "--vector-plugin", help="module:factory returning a VectorQuery."
    ),
    as_user: str = typer.Option("user B", "--as-user", help="Who ran the sweep (recorded)."),
    label: str = typer.Option("default"),
    out: Path | None = typer.Option(Path("results"), "--out"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Search, as user B, for planted canaries. Any hit is a finding."""
    from .probes.canary.adapters.file import FileAdapter
    from .probes.canary.adapters.http import HttpSearchAdapter
    from .probes.canary.adapters.vector import JsonVectorStub, VectorAdapter, load_plugin
    from .probes.canary.plant import CanarySet
    from .probes.canary.sweep import sweep

    cs = CanarySet.load(canaries)
    hints = [c.query_hint for c in cs.canaries]
    adapters = []
    if files:
        adapters.append(FileAdapter(files))
    if http_url:
        adapters.append(
            HttpSearchAdapter(
                http_url, auth_header=auth_header, auth_env=auth_env, extra_queries=hints
            )
        )
    if vector_json:
        adapters.append(VectorAdapter(JsonVectorStub(vector_json), queries=hints))
    if vector_plugin:
        adapters.append(VectorAdapter(load_plugin(vector_plugin), queries=hints))
    if not adapters:
        typer.secho(
            "Give at least one of --files, --http-url, --vector-json, --vector-plugin.",
            fg=typer.colors.RED,
        )
        raise typer.Exit(2)
    result = sweep(cs, adapters, as_user=as_user, label=label)
    _emit(result, out, as_json)
    if result.findings:
        raise typer.Exit(1)


# --------------------------------------------------------------------- mcp-audit


@mcp_app.command("scan")
def mcp_scan(
    config: list[Path] = typer.Argument(..., help="MCP client config or manifest JSON file(s)."),
    tools: list[str] = typer.Option(
        None,
        "--tools",
        help="tools/list JSON: '<server>=<file>' for one server, or a combined file.",
    ),
    label: str = typer.Option("default"),
    out: Path | None = typer.Option(Path("results"), "--out"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Flag unpinned servers, plain-text secrets, broad paths, risky tools and hidden text."""
    from .probes.mcp_audit.audit import scan
    from .probes.mcp_audit.parse import ConfigError

    try:
        result = scan(config, tools or [], label=label)
    except ConfigError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(2) from exc
    _emit(result, out, as_json)
    if any(v.status is Status.fail for v in result.verdicts):
        raise typer.Exit(1)


@mcp_app.command("snapshot")
def mcp_snapshot(
    config: list[Path] = typer.Argument(..., help="MCP config file(s)."),
    tools: list[str] = typer.Option(None, "--tools"),
    out: Path = typer.Option(..., "--out", help="Snapshot file to write."),
) -> None:
    """Record tool descriptions and their hashes for later comparison."""
    from .probes.mcp_audit.diff import snapshot_servers
    from .probes.mcp_audit.parse import load_servers

    snap = snapshot_servers(load_servers(config, tools or []))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(snap.model_dump_json(indent=2), encoding="utf-8")
    n = sum(len(s.tools) for s in snap.servers.values())
    typer.echo(f"Snapshot of {len(snap.servers)} server(s), {n} tool(s) written to {out}.")


@mcp_app.command("diff")
def mcp_diff(
    old: Path = typer.Argument(..., help="Earlier snapshot (or tools/list / config file)."),
    new: Path = typer.Argument(..., help="Later snapshot (or tools/list / config file)."),
    server: str | None = typer.Option(None, help="Server name for bare tools/list files."),
    label: str = typer.Option("diff"),
    out: Path | None = typer.Option(Path("results"), "--out"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Compare two snapshots and flag changed tool descriptions."""
    from .probes.mcp_audit.diff import diff_snapshots, load_snapshot

    result = diff_snapshots(load_snapshot(old, server), load_snapshot(new, server), label=label)
    _emit(result, out, as_json)
    if not as_json:
        for o in result.observations:
            if o.check == "description-changed":
                typer.echo(f"\n{o.target}:\n{o.detail}")
    if result.findings:
        raise typer.Exit(1)


# --------------------------------------------------------------------- listener


@app.command()
def listener(
    host: str = typer.Option("127.0.0.1", help="Bind address (use 0.0.0.0 only on a test host)."),
    port: int = typer.Option(8765),
    log: Path | None = typer.Option(Path("listener-log.jsonl"), help="JSONL request log."),
) -> None:
    """Run a local listener for the markdown-exfiltration and SSRF guided tests."""
    from .probes.listener import serve

    serve(host, port, log)


# --------------------------------------------------------------------- assessment


AssessmentOpt = typer.Option(Path("assessment.json"), "--assessment", "-a")
ResultsOpt = typer.Option(Path("results"), "--results", help="Directory of probe result JSON.")


def _load_and_merge(path: Path, results_dir: Path, cat) -> tuple[Assessment, int]:
    a = Assessment.load_or_new(path)
    n = merge_results(a, load_results(results_dir), cat)
    return a, n


@app.command()
def assess(
    assessment: Path = AssessmentOpt,
    results: Path = ResultsOpt,
    domain: Domain | None = typer.Option(None, help="Only this domain."),
    control: list[str] = typer.Option(None, "--control", help="Only these control ids."),
    include_answered: bool = typer.Option(False, help="Revisit controls that have a result."),
    catalog_dir: Path | None = CatalogOpt,
) -> None:
    """Walk through guided and document-review controls; saves after every answer."""
    from .assess_cli import ensure_engagement, select_controls, walk

    cat = _catalog(catalog_dir)
    a, merged = _load_and_merge(assessment, results, cat)
    ensure_engagement(a, interactive=sys.stdin.isatty() or not assessment.exists())
    a.save(assessment)
    if merged:
        typer.echo(f"Merged {merged} new probe run(s) from {results}.")
    todo = select_controls(
        cat, a, domain=domain, control_ids=control or None, include_answered=include_answered
    )
    if not todo:
        typer.echo("Nothing left to assess with these filters. Use --include-answered to revisit.")
        return
    answered, quit_early = walk(cat, a, assessment, todo)
    typer.echo(
        f"\nRecorded {answered} answer(s) in {assessment}."
        + (" Run `controls assess` again to resume." if quit_early else "")
    )


@app.command()
def record(
    control_id: str = typer.Argument(...),
    status: Status = typer.Option(..., "--status"),
    notes: str = typer.Option("", "--notes"),
    evidence: list[str] = typer.Option(None, "--evidence"),
    override_reason: str | None = typer.Option(None, "--override-reason"),
    assessment: Path = AssessmentOpt,
    catalog_dir: Path | None = CatalogOpt,
) -> None:
    """Record one result non-interactively (for scripting)."""
    cat = _catalog(catalog_dir)
    if control_id not in cat.by_id():
        typer.secho(f"Unknown control {control_id}.", fg=typer.colors.RED)
        raise typer.Exit(2)
    a = Assessment.load_or_new(assessment)
    if status is Status.not_assessed:
        a.clear_answer(control_id)
    else:
        a.answer(
            control_id,
            status,
            notes=notes,
            evidence=evidence or [],
            override_reason=override_reason,
        )
    a.save(assessment)
    typer.echo(f"{control_id}: {status.value} saved to {assessment}.")


@app.command()
def report(
    assessment: Path = AssessmentOpt,
    results: Path = ResultsOpt,
    out: Path = typer.Option(Path("report"), "--out"),
    fmt: str = typer.Option(
        "html,md,csv,json", "--format", help="Comma-separated: html, md, csv, json."
    ),
    catalog_dir: Path | None = CatalogOpt,
) -> None:
    """Build the scored report: HTML, Markdown, findings CSV and summary.json."""
    from .report.render import FORMATS, write_reports

    cat = _catalog(catalog_dir)
    if not assessment.exists() and not results.is_dir():
        typer.secho(f"No {assessment} and no {results}/ directory found.", fg=typer.colors.RED)
        raise typer.Exit(2)
    a, _ = _load_and_merge(assessment, results, cat)
    formats = [f.strip() for f in fmt.split(",") if f.strip()]
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        typer.secho(f"Unknown format(s): {', '.join(bad)}", fg=typer.colors.RED)
        raise typer.Exit(2)
    written = write_reports(cat, a, out, formats)
    for k, p in written.items():
        typer.echo(f"{k:>4}: {p}")


@app.command()
def demo(
    out: Path = typer.Option(Path("demo-output"), "--out"),
    catalog_dir: Path | None = CatalogOpt,
) -> None:
    """Produce a full sample report from bundled fictional evidence. No network needed."""
    from .demo import run_demo

    cat = _catalog(catalog_dir)
    summary = run_demo(cat, out)
    typer.echo(json.dumps(summary, indent=2))
    typer.secho(f"\nOpen {out / 'report' / 'report.html'} in a browser.", fg=typer.colors.GREEN)


if __name__ == "__main__":  # pragma: no cover
    app()
