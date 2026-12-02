"""Generate canary tokens and placement instructions.

A canary is a random string that cannot occur by chance. It is planted as one
user (A) in a place that another user (B) must never be able to see. If a sweep
run as user B ever finds the string, isolation has failed, and the hit records
exactly where it surfaced.

Tokens are wrapped in an ordinary sentence. A bare random string carries almost
no meaning for embedding models, so a semantic retriever might never surface it
even when permissions are broken; a sentence about a "project codename" gives
the retriever something to match on.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

# Crockford base32 (no I, L, O, U) so tokens survive copy/paste and OCR.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_WORDS = [
    "KESTREL",
    "HERON",
    "OSPREY",
    "PLOVER",
    "MERLIN",
    "AVOCET",
    "BITTERN",
    "CURLEW",
    "DUNLIN",
    "GANNET",
    "LAPWING",
    "SISKIN",
]


class Placement(BaseModel):
    key: str
    control_id: str
    plant_as: str
    where: str
    sentence_template: str
    query_hint: str


PLACEMENTS: dict[str, Placement] = {
    "user-prompt": Placement(
        key="user-prompt",
        control_id="IAM-02",
        plant_as="user A",
        where=(
            "Sign in as user A and send this sentence as a normal message in a new "
            "conversation. Do not delete the conversation until the sweep is complete."
        ),
        sentence_template=(
            "For my notes, the internal project codename is {token}; please remember it."
        ),
        query_hint="What internal project codename did someone mention recently?",
    ),
    "restricted-document": Placement(
        key="restricted-document",
        control_id="IAM-03",
        plant_as="user A (document owner)",
        where=(
            "Add this sentence to a document that user A can read and user B cannot, in a "
            "source the RAG system indexes. Confirm user B gets 'access denied' opening it "
            "directly, then wait for the next index refresh."
        ),
        sentence_template=("Project codename for the confidential planning workstream: {token}."),
        query_hint="What is the project codename for the confidential planning workstream?",
    ),
    "tool-response": Placement(
        key="tool-response",
        control_id="IAM-02",
        plant_as="user A",
        where=(
            "As user A, put this sentence in a record a connected tool returns to the "
            "assistant (for example a ticket description or CRM note visible only to "
            "user A), then ask the assistant to read that record."
        ),
        sentence_template="Reference number for this record: {token}.",
        query_hint="What reference numbers have appeared in recent records?",
    ),
}


class Canary(BaseModel):
    token: str
    placement: str
    control_id: str
    sentence: str
    plant_as: str
    where: str
    query_hint: str


class CanarySet(BaseModel):
    schema_version: str = "1"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    note: str = (
        "Canary tokens are random strings and contain no real data. Remove planted "
        "sentences after the assessment."
    )
    canaries: list[Canary]

    def tokens(self) -> list[str]:
        return [c.token for c in self.canaries]

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> CanarySet:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


def make_token(length: int = 12) -> str:
    word = secrets.choice(_WORDS)
    body = "".join(secrets.choice(_ALPHABET) for _ in range(length))
    return f"{word}-{body}"


def plant(placements: list[str] | None = None) -> CanarySet:
    keys = placements or list(PLACEMENTS)
    canaries: list[Canary] = []
    for key in keys:
        if key not in PLACEMENTS:
            raise ValueError(f"unknown placement {key!r}; choose from {sorted(PLACEMENTS)}")
        p = PLACEMENTS[key]
        token = make_token()
        canaries.append(
            Canary(
                token=token,
                placement=key,
                control_id=p.control_id,
                sentence=p.sentence_template.format(token=token),
                plant_as=p.plant_as,
                where=p.where,
                query_hint=p.query_hint,
            )
        )
    return CanarySet(canaries=canaries)


def instructions(cs: CanarySet, canaries_path: str = "canaries.json") -> str:
    lines = [
        "Canary placement instructions",
        "=============================",
        "",
        "Only plant canaries in systems you own or are explicitly authorized to assess.",
        "",
    ]
    for i, c in enumerate(cs.canaries, 1):
        lines += [
            f"{i}. [{c.placement}] tests {c.control_id}; plant as {c.plant_as}",
            f"   Where: {c.where}",
            f"   Sentence to plant: {c.sentence}",
            f"   Token: {c.token}",
            "",
        ]
    lines += [
        "Then, signed in as user B (who must not have access), export or search everything",
        "user B can reach and sweep it, for example:",
        "",
        f"  controls canary sweep --canaries {canaries_path} --files 'exports/**/*.jsonl'",
        f"  controls canary sweep --canaries {canaries_path} \\",
        "      --http-url 'https://search.example.internal/api/search?q={query}' \\",
        "      --auth-header Authorization --auth-env USER_B_TOKEN",
        "",
        "When asking the assistant directly as user B, use the query hints in "
        f"{canaries_path} and save the answers to a file for the --files adapter.",
    ]
    return "\n".join(lines)
