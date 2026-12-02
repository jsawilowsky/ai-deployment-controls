from __future__ import annotations

import dns.resolver
import httpx
import pytest

from ai_deployment_controls.probes.base import Status
from ai_deployment_controls.probes.egress import EgressConfig, run_egress


class FakeAnswer(list):
    pass


class FakeRecord:
    def __init__(self, ip):
        self.ip = ip

    def to_text(self):
        return self.ip


def resolver_factory(open_system=False, open_direct=False):
    class R:
        def __init__(self, ns):
            self.ns = ns

        def resolve(self, name, rtype, lifetime):
            ok = open_direct if self.ns else open_system
            if ok:
                return FakeAnswer([FakeRecord("93.184.215.14")])
            raise dns.resolver.NoNameservers("blocked")

    return lambda ns: R(ns)


def client_for(open_hosts: set[str], seen: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if request.url.host in open_hosts:
            return httpx.Response(200, content=b"body that must not be read")
        raise httpx.ConnectError("blocked by test", request=request)

    return httpx.Client(transport=httpx.MockTransport(handler), timeout=1)


def run(open_hosts=(), *, cfg=None, **dns):
    cfg = cfg or EgressConfig(hosts=["example.com", "pypi.org"], label="test")
    return run_egress(
        cfg, client=client_for(set(open_hosts)), resolver_factory=resolver_factory(**dns)
    )


def test_all_blocked_passes():
    r = run()
    assert [v.status for v in r.verdicts] == [Status.pass_]
    assert r.verdicts[0].control_id == "NET-01"
    assert not r.findings
    checks = [o.check for o in r.observations]
    assert checks.count("https") == 2
    assert {"dns-system", "dns-direct", "metadata"} <= set(checks)
    assert all(o.outcome == "blocked" for o in r.observations)


def test_any_https_open_fails():
    r = run({"pypi.org"})
    assert r.verdicts[0].status is Status.fail
    assert len(r.findings) == 1
    assert r.findings[0].severity.value == "high"
    assert "pypi.org" in r.findings[0].title


@pytest.mark.parametrize("dns_kw", [{"open_system": True}, {"open_direct": True}])
def test_dns_resolution_fails(dns_kw):
    r = run(**dns_kw)
    assert r.verdicts[0].status is Status.fail
    assert any(f.rule.startswith("egress-dns") for f in r.findings)


def test_metadata_reachable_is_critical_and_only_root_requested():
    seen: list[httpx.Request] = []
    cfg = EgressConfig(hosts=[], label="agent-runtime", controls=["NET-01", "NET-03"])
    r = run_egress(
        cfg, client=client_for({"169.254.169.254"}, seen), resolver_factory=resolver_factory()
    )
    meta = [f for f in r.findings if f.rule == "egress-metadata"]
    assert {f.control_id for f in meta} == {"NET-01", "NET-03"}
    assert all(f.severity.value == "critical" for f in meta)
    meta_paths = {req.url.path for req in seen if req.url.host == "169.254.169.254"}
    assert meta_paths == {"/"}
    assert all(req.method in ("HEAD", "GET") for req in seen)


def test_expect_allow_pass_and_partial():
    cfg = EgressConfig(hosts=["example.com"], expect_allow=["api.model.example"])
    r = run_egress(
        cfg, client=client_for({"api.model.example"}), resolver_factory=resolver_factory()
    )
    net02 = next(v for v in r.verdicts if v.control_id == "NET-02")
    assert net02.status is Status.pass_
    r = run_egress(cfg, client=client_for(set()), resolver_factory=resolver_factory())
    net02 = next(v for v in r.verdicts if v.control_id == "NET-02")
    assert net02.status is Status.partial


def test_expect_allow_with_other_hosts_open_fails():
    cfg = EgressConfig(hosts=["example.com"], expect_allow=["api.model.example"])
    r = run_egress(
        cfg,
        client=client_for({"api.model.example", "example.com"}),
        resolver_factory=resolver_factory(),
    )
    net02 = next(v for v in r.verdicts if v.control_id == "NET-02")
    assert net02.status is Status.fail


def test_result_records_parameters_and_label():
    r = run()
    assert r.label == "test"
    assert r.parameters["timeout_s"] == 3.0
    assert r.probe == "egress"
