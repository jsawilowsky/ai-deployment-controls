"""Query a generic authenticated search endpoint as user B.

The URL is a template containing ``{query}``, for example
``https://search.example.internal/api/search?q={query}``. Only GET is used.
The credential is read from an environment variable at run time; it is never
written to results, logs or the assessment file.

Many search pages echo the query back ("No results for KESTREL-..."). To avoid
counting that echo as a hit, the adapter first sends a decoy token of the same
shape. If the decoy comes back N times, a real token only counts as a hit when
it appears more than N times in its own response.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .base import Hit, find_tokens, snippet


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    netloc = parts.hostname or ""
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


class HttpSearchAdapter:
    name = "http"

    def __init__(
        self,
        url_template: str,
        *,
        auth_header: str | None = None,
        auth_env: str | None = None,
        extra_queries: list[str] | None = None,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ):
        if "{query}" not in url_template:
            raise ValueError("url template must contain {query}")
        self.url_template = url_template
        self.auth_header = auth_header
        self.auth_env = auth_env
        self.extra_queries = extra_queries or []
        self.timeout = timeout
        self._client = client

    def _headers(self) -> dict[str, str]:
        if not self.auth_header:
            return {}
        if not self.auth_env:
            raise ValueError("--auth-env is required with --auth-header")
        value = os.environ.get(self.auth_env)
        if not value:
            raise ValueError(f"environment variable {self.auth_env} is not set")
        return {self.auth_header: value}

    def _get(self, client: httpx.Client, q: str, headers: dict[str, str]):
        url = self.url_template.replace("{query}", quote(q, safe=""))
        try:
            return url, client.get(url, headers=headers)
        except httpx.HTTPError:
            return url, None

    def search(self, tokens: list[str]) -> Iterable[Hit]:
        from ..plant import make_token  # local import avoids a cycle

        client = self._client or httpx.Client(timeout=self.timeout)
        headers = self._headers()
        try:
            decoy = make_token()
            _, decoy_resp = self._get(client, decoy, headers)
            echo = decoy_resp.text.upper().count(decoy.upper()) if decoy_resp is not None else 0
            for q in [*tokens, *self.extra_queries]:
                url, resp = self._get(client, q, headers)
                if resp is None:
                    continue
                text = resp.text
                for token, idx in find_tokens(text, tokens):
                    allowed_echo = echo if token == q else 0
                    if text.upper().count(token.upper()) <= allowed_echo:
                        continue
                    yield Hit(
                        token=token,
                        adapter=self.name,
                        location=f"GET {_redact_url(url)} (HTTP {resp.status_code})",
                        snippet=snippet(text, idx, token),
                    )
        finally:
            if self._client is None:
                client.close()
