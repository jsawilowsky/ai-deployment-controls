"""Control catalog schema.

Every control in ``controls/*.yaml`` is validated against :class:`Control`.
Framework mappings are validated for *format* (and, for OWASP, against the
published 2025 list) so typos cannot slip in. Where the exact clause or
subcategory has not been verified, the literal string ``"TODO: verify"`` is
allowed and is counted by ``controls validate``.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

TODO = "TODO: verify"


class Domain(StrEnum):
    identity = "identity"
    network = "network"
    data = "data"
    agents = "agents"
    audit = "audit"
    governance = "governance"


DOMAIN_PREFIX: dict[Domain, str] = {
    Domain.identity: "IAM",
    Domain.network: "NET",
    Domain.data: "DATA",
    Domain.agents: "AGT",
    Domain.audit: "AUD",
    Domain.governance: "GOV",
}

DOMAIN_TITLE: dict[Domain, str] = {
    Domain.identity: "Identity & isolation",
    Domain.network: "Network & egress",
    Domain.data: "Data handling",
    Domain.agents: "Agents & tools",
    Domain.audit: "Audit & response",
    Domain.governance: "Governance",
}


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.critical: 10,
    Severity.high: 5,
    Severity.medium: 2,
    Severity.low: 1,
}


class TestType(StrEnum):
    automated = "automated"
    guided = "guided"
    document_review = "document_review"


class Surface(StrEnum):
    chat = "chat"
    rag = "rag"
    agent = "agent"
    mcp = "mcp"


#: Probes that can be named in ``Control.probe``.
KNOWN_PROBES = frozenset({"egress", "canary", "mcp-audit"})

#: OWASP Top 10 for LLM Applications, 2025 edition.
OWASP_LLM_2025: dict[str, str] = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}

_NIST_RE = re.compile(r"^(GOVERN|MAP|MEASURE|MANAGE) \d+(\.\d+)?$")
_ISO_RE = re.compile(r"^(Clause \d+(\.\d+)*|A\.\d+(\.\d+)*)$")
_ID_RE = re.compile(r"^(IAM|NET|DATA|AGT|AUD|GOV)-\d{2}$")


class FrameworkMappings(BaseModel):
    """Mappings to external frameworks.

    An empty list means "no meaningful mapping" (e.g. a network egress control
    has no OWASP LLM equivalent). ``"TODO: verify"`` means a mapping is likely
    but the exact reference has not been confirmed.
    """

    model_config = ConfigDict(extra="forbid")

    nist_ai_rmf: list[str] = Field(default_factory=list)
    iso_42001: list[str] = Field(default_factory=list)
    owasp_llm: list[str] = Field(default_factory=list)

    @field_validator("nist_ai_rmf")
    @classmethod
    def _nist(cls, v: list[str]) -> list[str]:
        for item in v:
            if item != TODO and not _NIST_RE.match(item):
                raise ValueError(
                    f"NIST AI RMF reference {item!r} must look like 'GOVERN 1' or "
                    f"'MANAGE 2.4' (or be {TODO!r})"
                )
        return v

    @field_validator("iso_42001")
    @classmethod
    def _iso(cls, v: list[str]) -> list[str]:
        for item in v:
            if item != TODO and not _ISO_RE.match(item):
                raise ValueError(
                    f"ISO/IEC 42001 reference {item!r} must look like 'Clause 6.1' or "
                    f"'A.6' (or be {TODO!r})"
                )
        return v

    @field_validator("owasp_llm")
    @classmethod
    def _owasp(cls, v: list[str]) -> list[str]:
        for item in v:
            if item != TODO and item not in OWASP_LLM_2025:
                raise ValueError(
                    f"OWASP LLM id {item!r} is not in the 2025 list ({', '.join(OWASP_LLM_2025)})"
                )
        return v

    def todo_count(self) -> int:
        return sum(
            1
            for lst in (self.nist_ai_rmf, self.iso_42001, self.owasp_llm)
            for x in lst
            if x == TODO
        )


class Control(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    domain: Domain
    title: str = Field(min_length=5)
    severity: Severity
    failure_story: str = Field(min_length=10)
    test_type: TestType
    probe: str | None = None
    applies_to: list[Surface] = Field(min_length=1)
    test_procedure: str = Field(min_length=10)
    evidence_required: list[str] = Field(min_length=1)
    remediation: str = Field(min_length=10)
    framework_mappings: FrameworkMappings

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not _ID_RE.match(v):
            raise ValueError(f"control id {v!r} must look like 'IAM-01'")
        return v

    @field_validator("failure_story")
    @classmethod
    def _one_sentence(cls, v: str) -> str:
        text = v.strip()
        # one sentence: a single terminal punctuation mark, at the end
        inner = re.findall(r"[.!?](\s|$)", text)
        if len(inner) != 1 or text[-1] not in ".!?":
            raise ValueError("failure_story must be exactly one sentence")
        return text

    @model_validator(mode="after")
    def _consistency(self) -> Control:
        prefix = DOMAIN_PREFIX[self.domain]
        if not self.id.startswith(prefix + "-"):
            raise ValueError(f"{self.id}: id prefix must be {prefix!r} for domain {self.domain}")
        if self.test_type is TestType.automated and not self.probe:
            raise ValueError(f"{self.id}: automated controls must name a probe")
        if self.probe is not None and self.probe not in KNOWN_PROBES:
            raise ValueError(
                f"{self.id}: unknown probe {self.probe!r} (known: {sorted(KNOWN_PROBES)})"
            )
        return self

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]
