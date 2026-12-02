from __future__ import annotations

import copy

import pytest
import yaml
from pydantic import ValidationError

from ai_deployment_controls.catalog import CatalogError, load_catalog
from ai_deployment_controls.schema import TODO, Control, Domain
from ai_deployment_controls.schema import TestType as CtlTestType

VALID = {
    "id": "IAM-99",
    "domain": "identity",
    "title": "A valid test control",
    "severity": "high",
    "failure_story": "Something bad happens because this control is missing.",
    "test_type": "guided",
    "applies_to": ["chat"],
    "test_procedure": "Do the thing and record what happens.",
    "evidence_required": ["A screenshot"],
    "remediation": "Implement the control properly.",
    "framework_mappings": {
        "nist_ai_rmf": ["GOVERN 1.6", "MANAGE 2.4", "MEASURE 2"],
        "iso_42001": ["A.6", "Clause 6.1", TODO],
        "owasp_llm": ["LLM01:2025"],
    },
}


def make(**changes):
    d = copy.deepcopy(VALID)
    for k, v in changes.items():
        if k.startswith("fm_"):
            d["framework_mappings"][k[3:]] = v
        else:
            d[k] = v
    return d


def test_seed_catalog_is_valid(catalog):
    assert 28 <= len(catalog.controls) <= 32
    by = catalog.by_domain()
    assert set(by) == set(Domain)
    assert all(len(v) >= 3 for v in by.values())
    assert len({c.id for c in catalog.controls}) == len(catalog.controls)


def test_seed_catalog_has_each_test_type_and_probe(catalog):
    types = {c.test_type for c in catalog.controls}
    assert types == set(CtlTestType)
    probes = {c.probe for c in catalog.controls if c.probe}
    assert probes == {"egress", "canary", "mcp-audit"}


def test_valid_control_parses():
    c = Control.model_validate(VALID)
    assert c.weight == 5
    assert c.framework_mappings.todo_count() == 1


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"id": "IAM-1"}, "must look like"),
        ({"id": "NET-01"}, "prefix must be 'IAM'"),
        ({"severity": "urgent"}, "severity"),
        ({"test_type": "automated"}, "must name a probe"),
        ({"probe": "portscan"}, "unknown probe"),
        ({"failure_story": "First sentence. Second sentence."}, "one sentence"),
        ({"fm_owasp_llm": ["LLM11:2025"]}, "not in the 2025 list"),
        ({"fm_owasp_llm": ["LLM01"]}, "not in the 2025 list"),
        ({"fm_nist_ai_rmf": ["Govern 1"]}, "NIST AI RMF reference"),
        ({"fm_iso_42001": ["Annex A 6"]}, "ISO/IEC 42001 reference"),
        ({"evidence_required": []}, "evidence_required"),
        ({"applies_to": ["fax"]}, "applies_to"),
        ({"unexpected": "x"}, "Extra inputs"),
    ],
)
def test_invalid_controls_rejected(changes, message):
    with pytest.raises(ValidationError) as exc:
        Control.model_validate(make(**changes))
    assert message.lower() in str(exc.value).lower()


def test_empty_mapping_lists_are_allowed():
    c = Control.model_validate(make(fm_owasp_llm=[], fm_iso_42001=[]))
    assert c.framework_mappings.owasp_llm == []


def _write(tmp_path, name, items):
    (tmp_path / name).write_text(yaml.safe_dump(items), encoding="utf-8")


def test_duplicate_ids_across_files(tmp_path):
    _write(tmp_path, "identity.yaml", [VALID])
    _write(tmp_path, "identity2.yaml", [VALID])
    with pytest.raises(CatalogError) as exc:
        load_catalog(tmp_path)
    assert any("duplicate control id IAM-99" in e for e in exc.value.errors)


def test_control_in_wrong_domain_file(tmp_path):
    _write(tmp_path, "network.yaml", [VALID])
    with pytest.raises(CatalogError) as exc:
        load_catalog(tmp_path)
    assert any("belongs in identity.yaml" in e for e in exc.value.errors)


def test_errors_name_file_and_control(tmp_path):
    _write(tmp_path, "identity.yaml", [make(severity="urgent")])
    with pytest.raises(CatalogError) as exc:
        load_catalog(tmp_path)
    assert exc.value.errors[0].startswith("identity.yaml: IAM-99: severity")


def test_failure_stories_are_one_sentence(catalog):
    for c in catalog.controls:
        assert c.failure_story.count(". ") == 0, c.id
