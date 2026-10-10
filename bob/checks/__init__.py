"""Check registry.

A check is an async function taking a Context and returning findings. Passive
checks only read what the crawl already fetched, or make ordinary requests a
browser would. Active checks send test inputs and only run in a full scan.
"""
from __future__ import annotations

from secrets import token_hex  # not `import secrets`: the checks.secrets module would shadow it
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from ..crawler import SiteMap
from ..http import Client
from ..models import Evidence, Exchange, Finding

CheckFn = Callable[["Context"], Awaitable[list[Finding]]]


@dataclass
class CheckInfo:
    id: str
    name: str
    owasp: str
    active: bool
    fn: CheckFn


REGISTRY: dict[str, CheckInfo] = {}


def check(id: str, name: str, owasp: str, active: bool = False):
    def wrap(fn: CheckFn) -> CheckFn:
        REGISTRY[id] = CheckInfo(id, name, owasp, active, fn)
        return fn
    return wrap


@dataclass
class Context:
    client: Client
    site: SiteMap
    options: dict = field(default_factory=dict)
    vulndb: object | None = None          # cve.vulndb.VulnDB, or None to skip lookups
    software: list = field(default_factory=list)
    _not_found: Exchange | None = None

    @property
    def scope(self):
        return self.client.scope

    def marker(self) -> str:
        """A unique, harmless string for spotting reflections."""
        return "bob" + token_hex(4)

    async def not_found(self) -> Exchange | None:
        """Response for a path that cannot exist, to tell real files from
        sites that answer 200 for everything ("soft 404s")."""
        if self._not_found is None:
            try:
                self._not_found = await self.client.get(self.scope.url(f"/{self.marker()}-missing.txt"))
            except Exception:
                return None
        return self._not_found

    @property
    def allow_post(self) -> bool:
        return bool(self.options.get("allow_post"))


def show_request(ex: Exchange) -> str:
    lines = [f"{ex.method} {ex.url}"]
    lines += [f"{k}: {v}" for k, v in ex.request_headers.items() if k.lower() != "user-agent"]
    if ex.request_body:
        lines += ["", ex.request_body[:500]]
    return "\n".join(lines)


def show_response(ex: Exchange, needle: str | None = None, headers: list[str] | None = None) -> str:
    lines = [f"HTTP {ex.status}  ({ex.elapsed * 1000:.0f} ms)"]
    for k, v in ex.response_headers.items():
        if headers is None or k in headers:
            lines.append(f"{k}: {v}")
    body = ex.excerpt(needle)
    if body:
        lines += ["", body]
    return "\n".join(lines)


def evidence(summary: str, ex: Exchange, needle: str | None = None,
             headers: list[str] | None = None) -> Evidence:
    return Evidence(summary, show_request(ex), show_response(ex, needle, headers))


def load_all() -> dict[str, CheckInfo]:
    """Import every check module so they register themselves."""
    from . import (  # noqa: F401
        cmdi,
        components,
        cookies,
        cors,
        csrf,
        errors,
        exposure,
        headers,
        integrity,
        listing,
        redirect,
        secrets,
        sqli,
        ssrf,
        ssti,
        tls,
        transport,
        traversal,
        xss,
    )
    return REGISTRY
