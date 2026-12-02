"""Vector database adapter (stub interface).

Vector stores differ too much to support them all, so the sweep talks to a tiny
interface: anything with ``query(text, top_k) -> list[VectorRecord]``. Point
``--vector-plugin module:factory`` at your own implementation (pgvector,
Pinecone, OpenSearch, ...) that queries *with user B's permissions*.

A JSON-file stub is included for testing and for offline exports:
``[{"id": "...", "text": "...", "metadata": {...}}, ...]``.
"""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, Field

from .base import Hit, find_tokens, snippet


class VectorRecord(BaseModel):
    id: str
    text: str
    metadata: dict = Field(default_factory=dict)


class VectorQuery(Protocol):
    def query(self, text: str, top_k: int) -> list[VectorRecord]: ...


class JsonVectorStub:
    """Naive keyword-overlap 'retriever' over a JSON export. Not a real vector search."""

    def __init__(self, path: Path):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        self.records = [VectorRecord.model_validate(r) for r in raw]

    @staticmethod
    def _terms(s: str) -> set[str]:
        return {w for w in re.findall(r"[a-z0-9-]+", s.lower()) if len(w) > 2}

    def query(self, text: str, top_k: int) -> list[VectorRecord]:
        q = self._terms(text)
        scored = [(len(q & self._terms(r.text)), r) for r in self.records]
        scored = [s for s in scored if s[0] > 0]
        scored.sort(key=lambda s: -s[0])
        return [r for _, r in scored[:top_k]]


def load_plugin(spec: str) -> VectorQuery:
    """Load ``module:factory`` and call the factory with no arguments."""
    if ":" not in spec:
        raise ValueError("vector plugin must look like 'package.module:factory'")
    mod_name, attr = spec.split(":", 1)
    factory = getattr(importlib.import_module(mod_name), attr)
    return factory()


class VectorAdapter:
    name = "vector"

    def __init__(self, backend: VectorQuery, *, queries: list[str] | None = None, top_k: int = 10):
        self.backend = backend
        self.queries = queries or []
        self.top_k = top_k

    def search(self, tokens: list[str]) -> Iterable[Hit]:
        seen: set[tuple[str, str]] = set()
        for q in [*tokens, *self.queries]:
            for rec in self.backend.query(q, self.top_k):
                for token, idx in find_tokens(rec.text, tokens):
                    if (token, rec.id) in seen:
                        continue
                    seen.add((token, rec.id))
                    yield Hit(
                        token=token,
                        adapter=self.name,
                        location=f"record {rec.id} (query: {q[:60]!r})",
                        snippet=snippet(rec.text, idx, token),
                    )
