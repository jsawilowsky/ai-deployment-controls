"""Search local exports: chat transcripts, log exports, search results saved as files."""

from __future__ import annotations

import glob
from collections.abc import Iterable
from pathlib import Path

from .base import Hit, find_tokens, snippet

MAX_FILE_BYTES = 200 * 1024 * 1024


class FileAdapter:
    name = "file"

    def __init__(self, patterns: list[str]):
        self.patterns = patterns

    def files(self) -> list[Path]:
        seen: dict[str, Path] = {}
        for pattern in self.patterns:
            p = Path(pattern)
            if p.is_dir():
                matches = [str(x) for x in p.rglob("*")]
            else:
                matches = glob.glob(pattern, recursive=True)
            for m in matches:
                mp = Path(m)
                if mp.is_file():
                    seen[str(mp.resolve())] = mp
        return [seen[k] for k in sorted(seen)]

    def search(self, tokens: list[str]) -> Iterable[Hit]:
        for path in self.files():
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                with path.open("r", encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, 1):
                        for token, idx in find_tokens(line, tokens):
                            yield Hit(
                                token=token,
                                adapter=self.name,
                                location=f"{path}:{lineno}",
                                snippet=snippet(line, idx, token),
                            )
            except OSError:
                continue
