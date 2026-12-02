from __future__ import annotations

import json
import re

import httpx
import pytest

from ai_deployment_controls.probes.base import Confidence, Status
from ai_deployment_controls.probes.canary.adapters.file import FileAdapter
from ai_deployment_controls.probes.canary.adapters.http import HttpSearchAdapter
from ai_deployment_controls.probes.canary.adapters.vector import (
    JsonVectorStub,
    VectorAdapter,
)
from ai_deployment_controls.probes.canary.plant import (
    PLACEMENTS,
    CanarySet,
    instructions,
    make_token,
    plant,
)
from ai_deployment_controls.probes.canary.sweep import sweep

TOKEN_RE = re.compile(r"^[A-Z]+-[0-9A-HJKMNP-TV-Z]{12}$")


def test_tokens_are_random_and_well_formed():
    tokens = {make_token() for _ in range(500)}
    assert len(tokens) == 500
    assert all(TOKEN_RE.match(t) for t in tokens)


def test_plant_all_placements_and_instructions(tmp_path):
    cs = plant()
    assert {c.placement for c in cs.canaries} == set(PLACEMENTS)
    for c in cs.canaries:
        assert c.token in c.sentence
    text = instructions(cs)
    for c in cs.canaries:
        assert c.sentence in text
    assert "authorized" in text
    p = tmp_path / "c.json"
    cs.save(p)
    assert CanarySet.load(p).tokens() == cs.tokens()


def test_plant_unknown_placement():
    with pytest.raises(ValueError):
        plant(["nowhere"])


@pytest.fixture
def canaries():
    return plant()


def test_file_adapter_finds_hit_with_line_number(tmp_path, canaries):
    user_a = canaries.canaries[0]
    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "search.jsonl").write_text(
        json.dumps({"q": "x"}) + "\n" + json.dumps({"excerpt": user_a.sentence.lower()}) + "\n"
    )
    (exports / "other.txt").write_text("nothing here\n")
    hits = list(FileAdapter([str(exports)]).search(canaries.tokens()))
    assert len(hits) == 1
    assert hits[0].location.endswith("search.jsonl:2")
    assert user_a.token.lower() in hits[0].snippet.lower()


def test_file_adapter_glob(tmp_path, canaries):
    (tmp_path / "a.log").write_text(canaries.canaries[1].token)
    hits = list(FileAdapter([str(tmp_path / "*.log")]).search(canaries.tokens()))
    assert len(hits) == 1


def _search_client(index: dict[str, str], echo: bool, seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        q = request.url.params.get("q", "")
        body = f"<h1>Results for {q}</h1>" if echo else "<h1>Results</h1>"
        for text in index.values():
            if q.lower() in text.lower():
                body += f"<p>{text}</p>"
        return httpx.Response(200, text=body)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_http_adapter_ignores_echoed_query(monkeypatch, canaries):
    monkeypatch.setenv("USER_B_TOKEN", "Bearer test-b")
    seen: list = []
    client = _search_client({}, echo=True, seen=seen)
    adapter = HttpSearchAdapter(
        "https://search.example/api?q={query}",
        auth_header="Authorization",
        auth_env="USER_B_TOKEN",
        client=client,
    )
    assert list(adapter.search(canaries.tokens())) == []
    assert all(r.headers["Authorization"] == "Bearer test-b" for r in seen)
    assert all(r.method == "GET" for r in seen)


def test_http_adapter_reports_real_hit_even_with_echo(monkeypatch, canaries):
    leaked = canaries.canaries[1]
    seen: list = []
    client = _search_client({"doc1": leaked.sentence}, echo=True, seen=seen)
    adapter = HttpSearchAdapter("https://search.example/api?q={query}", client=client)
    hits = list(adapter.search(canaries.tokens()))
    assert [h.token for h in hits] == [leaked.token]
    assert hits[0].location.startswith("GET https://search.example/api")


def test_http_adapter_secret_not_in_result(monkeypatch, canaries):
    monkeypatch.setenv("USER_B_TOKEN", "Bearer super-secret-value")
    leaked = canaries.canaries[0]
    client = _search_client({"d": leaked.sentence}, echo=False, seen=[])
    adapter = HttpSearchAdapter(
        "https://user:pw@search.example/api?q={query}",
        auth_header="Authorization",
        auth_env="USER_B_TOKEN",
        client=client,
    )
    result = sweep(canaries, [adapter])
    dumped = result.model_dump_json()
    assert "super-secret-value" not in dumped
    assert "user:pw" not in dumped
    assert result.findings


def test_http_adapter_requires_query_placeholder_and_env(monkeypatch):
    with pytest.raises(ValueError):
        HttpSearchAdapter("https://x/search")
    monkeypatch.delenv("MISSING_ENV", raising=False)
    a = HttpSearchAdapter("https://x/?q={query}", auth_header="X-Key", auth_env="MISSING_ENV")
    with pytest.raises(ValueError):
        list(a.search(["T"]))


def test_vector_stub_semantic_query_finds_restricted_doc(tmp_path, canaries):
    restricted = next(c for c in canaries.canaries if c.placement == "restricted-document")
    records = [
        {"id": "hr-1", "text": "Benefits overview for all staff."},
        {"id": "hr-9", "text": restricted.sentence, "metadata": {"acl": "hr-only"}},
    ]
    p = tmp_path / "vec.json"
    p.write_text(json.dumps(records))
    adapter = VectorAdapter(JsonVectorStub(p), queries=[restricted.query_hint])
    hits = list(adapter.search(canaries.tokens()))
    assert len(hits) == 1 and "hr-9" in hits[0].location


def test_sweep_verdicts(tmp_path, canaries):
    leaked = next(c for c in canaries.canaries if c.placement == "user-prompt")
    (tmp_path / "export.txt").write_text(f"history: {leaked.sentence}\n")
    r = sweep(canaries, [FileAdapter([str(tmp_path)])], as_user="bob")
    by = {v.control_id: v for v in r.verdicts}
    assert by["IAM-02"].status is Status.fail
    assert by["IAM-02"].confidence is Confidence.definitive
    assert by["IAM-03"].status is Status.pass_
    assert by["IAM-03"].confidence is Confidence.limited
    assert r.findings[0].severity.value == "critical"
    assert "bob" in r.findings[0].title


def test_sweep_no_hits_is_limited_pass(tmp_path, canaries):
    (tmp_path / "x.txt").write_text("clean")
    r = sweep(canaries, [FileAdapter([str(tmp_path)])])
    assert all(v.status is Status.pass_ and v.confidence is Confidence.limited for v in r.verdicts)
