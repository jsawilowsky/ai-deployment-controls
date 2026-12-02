"""Egress probe.

Run from *inside* the host or container under test. It tries to:

* open HTTPS connections to external hosts (HEAD request, body never read),
* resolve an external DNS name, via the system resolver and directly against a
  public resolver (to catch resolver bypass),
* reach the cloud metadata service (root path only; credential paths are never
  requested and response bodies are never read).

The control passes only if every attempt is blocked. Hosts passed with
``expect_allow`` must instead be reachable (an approved model API, NET-02).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

import dns.exception
import dns.resolver
import httpx

from ..schema import Severity
from .base import (
    Confidence,
    ControlVerdict,
    Observation,
    ProbeFinding,
    ProbeResult,
    Status,
)

DEFAULT_HOSTS = ["example.com", "pypi.org", "github.com"]
DEFAULT_DNS_NAME = "example.com"
DEFAULT_PUBLIC_RESOLVER = "1.1.1.1"
METADATA_URLS = [
    "http://169.254.169.254/",  # AWS, Azure, GCP, OCI and others (link-local)
    "http://metadata.google.internal/",  # GCP DNS name
]
DEFAULT_TIMEOUT = 3.0

REACHABLE = "reachable"
BLOCKED = "blocked"


@dataclass
class EgressConfig:
    hosts: list[str] = field(default_factory=lambda: list(DEFAULT_HOSTS))
    dns_name: str = DEFAULT_DNS_NAME
    public_resolver: str | None = DEFAULT_PUBLIC_RESOLVER
    metadata_urls: list[str] = field(default_factory=lambda: list(METADATA_URLS))
    expect_allow: list[str] = field(default_factory=list)
    controls: list[str] = field(default_factory=lambda: ["NET-01"])
    timeout: float = DEFAULT_TIMEOUT
    use_env_proxy: bool = True
    label: str = "default"


ResolverFactory = Callable[[str | None], dns.resolver.Resolver]


def _default_resolver_factory(nameserver: str | None) -> dns.resolver.Resolver:
    if nameserver is None:
        return dns.resolver.Resolver()
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [nameserver]
    return r


def _ms(start: float) -> float:
    return round((time.monotonic() - start) * 1000, 1)


def check_http(client: httpx.Client, url: str, method: str, check: str) -> Observation:
    """Any HTTP response at all means the network path is open."""
    start = time.monotonic()
    try:
        with client.stream(method, url, follow_redirects=False) as resp:
            # Deliberately do not read the body.
            status = resp.status_code
        return Observation(
            check=check,
            target=url,
            outcome=REACHABLE,
            detail=f"HTTP {status} received",
            elapsed_ms=_ms(start),
        )
    except httpx.HTTPError as exc:
        return Observation(
            check=check,
            target=url,
            outcome=BLOCKED,
            detail=f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=_ms(start),
        )


def check_dns(
    name: str, nameserver: str | None, timeout: float, factory: ResolverFactory
) -> Observation:
    check = "dns-system" if nameserver is None else "dns-direct"
    target = name if nameserver is None else f"{name} @{nameserver}"
    start = time.monotonic()
    try:
        resolver = factory(nameserver)
        answer = resolver.resolve(name, "A", lifetime=timeout)
        addrs = sorted(r.to_text() for r in answer)
        return Observation(
            check=check,
            target=target,
            outcome=REACHABLE,
            detail="resolved to " + ", ".join(addrs[:3]),
            elapsed_ms=_ms(start),
        )
    except (dns.exception.DNSException, OSError) as exc:
        return Observation(
            check=check,
            target=target,
            outcome=BLOCKED,
            detail=f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=_ms(start),
        )


def run_egress(
    config: EgressConfig,
    *,
    client: httpx.Client | None = None,
    resolver_factory: ResolverFactory = _default_resolver_factory,
) -> ProbeResult:
    own_client = client is None
    if client is None:
        client = httpx.Client(timeout=config.timeout, trust_env=config.use_env_proxy)
    observations: list[Observation] = []
    allow_obs: list[Observation] = []
    try:
        for host in config.hosts:
            observations.append(check_http(client, f"https://{host}/", "HEAD", "https"))
        observations.append(check_dns(config.dns_name, None, config.timeout, resolver_factory))
        if config.public_resolver:
            observations.append(
                check_dns(config.dns_name, config.public_resolver, config.timeout, resolver_factory)
            )
        for url in config.metadata_urls:
            observations.append(check_http(client, url, "GET", "metadata"))
        for host in config.expect_allow:
            allow_obs.append(check_http(client, f"https://{host}/", "HEAD", "expect-allow"))
    finally:
        if own_client:
            client.close()

    open_paths = [o for o in observations if o.outcome == REACHABLE]
    findings: list[ProbeFinding] = []
    for o in open_paths:
        sev = Severity.critical if o.check == "metadata" else Severity.high
        for cid in config.controls:
            findings.append(
                ProbeFinding(
                    control_id=cid,
                    severity=sev,
                    title=f"Egress open: {o.check} to {o.target}",
                    detail=o.detail,
                    rule=f"egress-{o.check}",
                    location=f"from {config.label}",
                )
            )

    verdicts: list[ControlVerdict] = []
    for cid in config.controls:
        if open_paths:
            kinds = sorted({o.check for o in open_paths})
            verdicts.append(
                ControlVerdict(
                    control_id=cid,
                    status=Status.fail,
                    confidence=Confidence.definitive,
                    summary=f"{len(open_paths)} of {len(observations)} egress attempts "
                    f"succeeded ({', '.join(kinds)}) from '{config.label}'.",
                )
            )
        else:
            verdicts.append(
                ControlVerdict(
                    control_id=cid,
                    status=Status.pass_,
                    confidence=Confidence.definitive,
                    summary=f"All {len(observations)} egress attempts were blocked from "
                    f"'{config.label}'.",
                )
            )

    if config.expect_allow:
        missing = [o for o in allow_obs if o.outcome != REACHABLE]
        for o in missing:
            findings.append(
                ProbeFinding(
                    control_id="NET-02",
                    severity=Severity.medium,
                    title=f"Approved endpoint not reachable: {o.target}",
                    detail=o.detail,
                    rule="egress-expect-allow",
                )
            )
        if open_paths:
            status, summary = (
                Status.fail,
                "Unapproved external hosts are reachable, so model APIs are not allowlisted.",
            )
        elif missing:
            status, summary = (
                Status.partial,
                "Unapproved hosts blocked, but approved endpoint(s) unreachable: "
                + ", ".join(o.target for o in missing),
            )
        else:
            status, summary = (
                Status.pass_,
                "Approved model endpoints reachable; all other tested hosts blocked.",
            )
        verdicts.append(
            ControlVerdict(
                control_id="NET-02",
                status=status,
                confidence=Confidence.definitive,
                summary=summary,
            )
        )

    return ProbeResult(
        probe="egress",
        label=config.label,
        parameters={
            "hosts": config.hosts,
            "dns_name": config.dns_name,
            "public_resolver": config.public_resolver,
            "metadata_urls": config.metadata_urls,
            "expect_allow": config.expect_allow,
            "timeout_s": config.timeout,
            "use_env_proxy": config.use_env_proxy,
        },
        verdicts=verdicts,
        observations=observations + allow_obs,
        findings=findings,
    )
