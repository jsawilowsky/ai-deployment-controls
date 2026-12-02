"""Load, validate and render the control catalog."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from .schema import DOMAIN_TITLE, OWASP_LLM_2025, Control, Domain

DOMAIN_FILES: dict[Domain, str] = {
    Domain.identity: "identity.yaml",
    Domain.network: "network.yaml",
    Domain.data: "data.yaml",
    Domain.agents: "agents.yaml",
    Domain.audit: "audit.yaml",
    Domain.governance: "governance.yaml",
}

README_START = "<!-- catalog:start -->"
README_END = "<!-- catalog:end -->"


class CatalogError(Exception):
    """Raised when one or more controls fail validation."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


def default_catalog_dir() -> Path:
    """Locate the bundled catalog.

    In a wheel the YAML is force-included as ``ai_deployment_controls/_controls``;
    in an editable/source checkout it lives at ``<repo>/controls``.
    """
    pkg = Path(__file__).resolve().parent
    packaged = pkg / "_controls"
    if packaged.is_dir():
        return packaged
    return pkg.parent.parent / "controls"


@dataclass
class Catalog:
    controls: list[Control]

    def by_id(self) -> dict[str, Control]:
        return {c.id: c for c in self.controls}

    def by_domain(self) -> dict[Domain, list[Control]]:
        out: dict[Domain, list[Control]] = {d: [] for d in Domain}
        for c in self.controls:
            out[c.domain].append(c)
        return out

    def get(self, control_id: str) -> Control:
        return self.by_id()[control_id]

    def todo_count(self) -> int:
        return sum(c.framework_mappings.todo_count() for c in self.controls)


def load_catalog(directory: Path | None = None) -> Catalog:
    directory = directory or default_catalog_dir()
    errors: list[str] = []
    controls: list[Control] = []
    files = sorted(directory.glob("*.yaml"))
    if not files:
        raise CatalogError([f"no control files found in {directory}"])
    for path in files:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: invalid YAML: {exc}")
            continue
        if not isinstance(raw, list):
            errors.append(f"{path.name}: top level must be a list of controls")
            continue
        for i, item in enumerate(raw):
            label = item.get("id", f"item {i}") if isinstance(item, dict) else f"item {i}"
            try:
                control = Control.model_validate(item)
            except ValidationError as exc:
                for err in exc.errors():
                    loc = ".".join(str(p) for p in err["loc"]) or "(control)"
                    errors.append(f"{path.name}: {label}: {loc}: {err['msg']}")
                continue
            expected = DOMAIN_FILES.get(control.domain)
            if expected and path.name != expected:
                errors.append(
                    f"{path.name}: {control.id}: domain {control.domain} belongs in {expected}"
                )
            controls.append(control)
    seen: dict[str, int] = {}
    for c in controls:
        seen[c.id] = seen.get(c.id, 0) + 1
    errors.extend(f"duplicate control id {cid}" for cid, n in seen.items() if n > 1)
    if errors:
        raise CatalogError(errors)
    order = list(Domain)
    controls.sort(key=lambda c: (order.index(c.domain), c.id))
    return Catalog(controls)


def _fmt(items: list[str]) -> str:
    return ", ".join(items) if items else "—"


def render_markdown_table(catalog: Catalog) -> str:
    lines = [
        "| ID | Control | Severity | Test | NIST AI RMF | ISO/IEC 42001 | OWASP LLM (2025) |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in catalog.controls:
        test = c.test_type.value.replace("_", " ")
        if c.probe:
            test += f" (`{c.probe}`)"
        owasp = [
            x.split(":")[0] if x.startswith("LLM") else x for x in c.framework_mappings.owasp_llm
        ]
        lines.append(
            f"| {c.id} | {c.title} | {c.severity.value} | {test} | "
            f"{_fmt(c.framework_mappings.nist_ai_rmf)} | {_fmt(c.framework_mappings.iso_42001)} | "
            f"{_fmt(owasp)} |"
        )
    counts = {d: len(v) for d, v in catalog.by_domain().items()}
    summary = ", ".join(f"{DOMAIN_TITLE[d]} ({n})" for d, n in counts.items())
    lines.append("")
    lines.append(f"{len(catalog.controls)} controls: {summary}.")
    return "\n".join(lines)


def update_readme(readme: Path, table: str) -> bool:
    """Replace the block between catalog markers. Returns True if the file changed."""
    text = readme.read_text(encoding="utf-8")
    start = text.find(README_START)
    end = text.find(README_END)
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"{readme} has no {README_START} ... {README_END} block")
    new = text[: start + len(README_START)] + "\n" + table + "\n" + text[end:]
    if new == text:
        return False
    readme.write_text(new, encoding="utf-8")
    return True


__all__ = [
    "Catalog",
    "CatalogError",
    "OWASP_LLM_2025",
    "default_catalog_dir",
    "load_catalog",
    "render_markdown_table",
    "update_readme",
]
