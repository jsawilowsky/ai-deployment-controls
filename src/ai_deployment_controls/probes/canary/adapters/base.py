from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from pydantic import BaseModel

SNIPPET_RADIUS = 40


class Hit(BaseModel):
    token: str
    adapter: str
    location: str
    snippet: str


class SweepAdapter(Protocol):
    name: str

    def search(self, tokens: list[str]) -> Iterable[Hit]: ...


def find_tokens(text: str, tokens: list[str]) -> list[tuple[str, int]]:
    """Case-insensitive search. Returns (token, index) for every token found."""
    upper = text.upper()
    found = []
    for t in tokens:
        idx = upper.find(t.upper())
        if idx != -1:
            found.append((t, idx))
    return found


def snippet(text: str, idx: int, token: str) -> str:
    start = max(0, idx - SNIPPET_RADIUS)
    end = min(len(text), idx + len(token) + SNIPPET_RADIUS)
    out = text[start:end].replace("\n", " ").replace("\r", " ")
    return ("…" if start > 0 else "") + out + ("…" if end < len(text) else "")
