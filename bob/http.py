"""The only way bob talks to a target.

Every request goes through Client.request, which refuses out-of-scope URLs,
connects to the pinned IP, enforces the rate limit and request budget, and
records the exchange so checks can quote it as evidence.
"""
from __future__ import annotations

import asyncio
import time
from urllib.parse import urlsplit, urlunsplit

import httpx

from .config import Settings, settings as default_settings
from .models import Exchange
from .scope import Scope


class OutOfScope(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class Cancelled(Exception):
    pass


def _merge_headers(items) -> dict[str, str]:
    """Lowercase header dict. Repeated headers are joined; Set-Cookie with
    newlines, because cookie values may themselves contain commas."""
    out: dict[str, str] = {}
    for k, v in items:
        k = k.lower()
        if k in out:
            out[k] += ("\n" if k == "set-cookie" else ", ") + v
        else:
            out[k] = v
    return out


class Client:
    def __init__(self, scope: Scope, cfg: Settings = default_settings,
                 rps: float | None = None):
        self.scope = scope
        self.cfg = cfg
        self.interval = 1.0 / (rps or cfg.requests_per_second)
        self.sent = 0
        self.cancelled = False
        self._next_slot = 0.0
        self._rate_lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(cfg.concurrency)
        self._http = httpx.AsyncClient(
            # TLS problems are reported by the TLS check rather than stopping the scan.
            verify=False,
            follow_redirects=False,
            timeout=cfg.timeout,
            headers={"User-Agent": cfg.user_agent},
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "Client":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def _wait_turn(self) -> None:
        async with self._rate_lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self.interval
        if wait > 0:
            await asyncio.sleep(wait)

    def _pinned(self, url: str) -> tuple[str, str, str]:
        """Rewrite the URL to the pinned IP; return (url, host header, sni)."""
        parts = urlsplit(url)
        host = parts.hostname
        ip = self.scope.pins.get(host)
        if not ip:
            return url, parts.netloc, host
        netloc = f"[{ip}]" if ":" in ip else ip
        if parts.port:
            netloc += f":{parts.port}"
        return urlunsplit(parts._replace(netloc=netloc)), parts.netloc, host

    async def request(self, method: str, url: str, *, headers: dict | None = None,
                      data: dict | str | None = None, params: dict | None = None) -> Exchange:
        if self.cancelled:
            raise Cancelled()
        if params:
            url = str(httpx.URL(url).copy_merge_params(params))
        if not self.scope.allows(url):
            raise OutOfScope(url)
        if self.sent >= self.cfg.max_requests:
            raise BudgetExceeded(f"request budget of {self.cfg.max_requests} used up")
        self.sent += 1
        real_url, host_header, sni = self._pinned(url)
        hdrs = {"Host": host_header, **(headers or {})}
        async with self._sem:
            await self._wait_turn()
            start = time.monotonic()
            req = self._http.build_request(method, real_url, headers=hdrs,
                                           data=data if isinstance(data, dict) else None,
                                           content=data if isinstance(data, str) else None,
                                           extensions={"sni_hostname": sni})
            resp = await self._http.send(req, stream=True)
            try:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= self.cfg.max_body:
                        break
                raw = b"".join(chunks)[: self.cfg.max_body]
            finally:
                await resp.aclose()
            elapsed = time.monotonic() - start
        body = raw.decode(resp.encoding or "utf-8", "replace") if raw else ""
        return Exchange(
            method=method,
            url=url,
            request_headers={k: v for k, v in hdrs.items()},
            request_body=(data if isinstance(data, str) else
                          "&".join(f"{k}={v}" for k, v in data.items()) if data else None),
            status=resp.status_code,
            response_headers=_merge_headers(resp.headers.multi_items()),
            response_body=body,
            elapsed=elapsed,
        )

    async def get(self, url: str, **kw) -> Exchange:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Exchange:
        return await self.request("POST", url, **kw)
