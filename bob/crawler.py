"""Breadth-first crawl of one site, within scope, using GET requests only."""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .htmlparse import ParsedForm, ParsedPage, parse
from .http import BudgetExceeded, Client, OutOfScope
from .models import Exchange
from .scope import normalize_url

SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|webp|svg|ico|bmp|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|"
                      r"zip|gz|tgz|rar|7z|pdf|docx?|xlsx?|pptx?|exe|dmg|iso)$", re.I)
# Never follow links that look like they change state.
UNSAFE_PATH = re.compile(r"log-?out|sign-?out|delete|remove|destroy|unsubscribe|reset", re.I)
JS_ENDPOINT = re.compile(r"""["'`](/(?:api|v\d|rest|graphql|wp-json|ajax)[\w\-./]*)["'`]""")


@dataclass
class Page:
    url: str
    depth: int
    exchange: Exchange
    parsed: ParsedPage | None = None

    @property
    def status(self) -> int:
        return self.exchange.status

    @property
    def content_type(self) -> str:
        return self.exchange.response_headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml")


@dataclass
class InjectionPoint:
    """Somewhere user input goes in: a query string or a form."""
    method: str               # "get" or "post"
    url: str                  # action URL without the query string
    params: dict[str, str]    # parameter name -> example value
    source: str               # "query" or "form"
    page: str                 # page it was found on

    @property
    def key(self) -> tuple:
        return (self.method, self.url, tuple(sorted(self.params)))


@dataclass
class SiteMap:
    origin: str
    pages: dict[str, Page] = field(default_factory=dict)
    scripts: dict[str, Exchange] = field(default_factory=dict)
    points: list[InjectionPoint] = field(default_factory=list)
    forms: list[tuple[str, ParsedForm]] = field(default_factory=list)
    external_scripts: list[tuple[str, str, str | None]] = field(default_factory=list)
    redirects_out: list[tuple[str, str]] = field(default_factory=list)
    js_endpoints: list[str] = field(default_factory=list)
    skipped_unsafe: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def html_pages(self) -> list[Page]:
        return [p for p in self.pages.values() if p.is_html]

    def add_point(self, point: InjectionPoint) -> None:
        if point.params and all(p.key != point.key for p in self.points):
            self.points.append(point)


def _strip_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def _pattern(url: str) -> tuple:
    """Pages that differ only in parameter values share a pattern."""
    p = urlsplit(url)
    return (p.path, tuple(sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True))))


class Crawler:
    def __init__(self, client: Client, max_pages: int = 150, max_depth: int = 4,
                 per_pattern: int = 3, on_page: Callable[[Page], None] | None = None):
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.per_pattern = per_pattern
        self.on_page = on_page

    async def crawl(self) -> SiteMap:
        scope = self.client.scope
        site = SiteMap(origin=scope.origin)
        queue: deque[tuple[str, int]] = deque([(scope.url("/"), 0)])
        seen: set[str] = set()
        patterns: dict[tuple, int] = {}

        for url in await self._seeds(site):
            queue.append((url, 1))

        while queue and len(site.pages) < self.max_pages:
            url, depth = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            pat = _pattern(url)
            if patterns.get(pat, 0) >= self.per_pattern:
                continue
            patterns[pat] = patterns.get(pat, 0) + 1
            try:
                ex = await self.client.get(url)
            except BudgetExceeded:
                site.errors.append("request budget reached during crawl")
                break
            except OutOfScope:
                continue
            except Exception as e:  # network errors on one page shouldn't end the scan
                site.errors.append(f"{url}: {e.__class__.__name__}")
                continue

            page = Page(url, depth, ex)
            site.pages[url] = page
            if self.on_page:
                self.on_page(page)
            self._record_query(site, url)

            if ex.status in (301, 302, 303, 307, 308) and "location" in ex.response_headers:
                target = normalize_url(ex.response_headers["location"], url)
                if target and scope.allows(target):
                    queue.appendleft((target, depth))
                elif target:
                    site.redirects_out.append((url, target))
                continue
            if not page.is_html:
                continue
            page.parsed = parse(ex.response_body)
            for link in self._links(site, page):
                if depth + 1 <= self.max_depth and link not in seen:
                    queue.append((link, depth + 1))
            await self._scripts(site, page)
            while site.js_endpoints:
                endpoint = site.js_endpoints.pop()
                if endpoint not in seen:
                    queue.append((endpoint, depth + 1))
        return site

    async def _seeds(self, site: SiteMap) -> list[str]:
        """Extra starting points from robots.txt and sitemap.xml."""
        scope = self.client.scope
        urls: list[str] = []
        sitemaps = [scope.url("/sitemap.xml")]
        try:
            robots = await self.client.get(scope.url("/robots.txt"))
            if robots.status == 200 and "text/html" not in robots.response_headers.get("content-type", ""):
                for line in robots.response_body.splitlines():
                    key, _, value = line.partition(":")
                    value = value.strip().split("*")[0].split("$")[0]
                    key = key.strip().lower()
                    if key in ("allow", "disallow") and value.startswith("/"):
                        if (u := normalize_url(value, scope.origin)) and scope.allows(u):
                            urls.append(u)
                    elif key == "sitemap" and value:
                        if (u := normalize_url(value, scope.origin)) and scope.allows(u):
                            sitemaps.append(u)
        except (OutOfScope, BudgetExceeded):
            pass
        except Exception as e:
            site.errors.append(f"robots.txt: {e.__class__.__name__}")
        for sm in dict.fromkeys(sitemaps):
            try:
                ex = await self.client.get(sm)
            except Exception:
                continue
            if ex.status == 200 and "<loc>" in ex.response_body:
                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", ex.response_body)[:200]:
                    if (u := normalize_url(loc)) and scope.allows(u):
                        urls.append(u)
        return [u for u in dict.fromkeys(urls) if not UNSAFE_PATH.search(urlsplit(u).path)]

    def _links(self, site: SiteMap, page: Page) -> list[str]:
        scope = self.client.scope
        out = []
        for raw in page.parsed.links:
            url = normalize_url(raw, page.url)
            if not url or not scope.allows(url) or SKIP_EXT.search(urlsplit(url).path):
                continue
            if UNSAFE_PATH.search(url):
                site.skipped_unsafe.append(url)
                continue
            out.append(url)
        for form in page.parsed.forms:
            action = normalize_url(form.action or page.url, page.url)
            if not action or not scope.allows(action):
                continue
            site.forms.append((page.url, form))
            params = {f.name: f.value for f in form.fields if f.type not in ("submit", "button", "image", "file")}
            site.add_point(InjectionPoint(form.method if form.method in ("get", "post") else "get",
                                          _strip_query(action), params, "form", page.url))
        return out

    def _record_query(self, site: SiteMap, url: str) -> None:
        q = urlsplit(url).query
        if q:
            params = dict(parse_qsl(q, keep_blank_values=True))
            site.add_point(InjectionPoint("get", _strip_query(url), params, "query", url))

    async def _scripts(self, site: SiteMap, page: Page) -> None:
        scope = self.client.scope
        for s in page.parsed.scripts:
            if s.src is None:
                self._endpoints(site, s.inline)
                continue
            url = normalize_url(s.src, page.url)
            if not url:
                continue
            if not scope.allows(url):
                site.external_scripts.append((page.url, url, s.integrity))
                continue
            if url in site.scripts:
                continue
            try:
                ex = await self.client.get(url)
            except (OutOfScope, BudgetExceeded):
                continue
            except Exception as e:
                site.errors.append(f"{url}: {e.__class__.__name__}")
                continue
            site.scripts[url] = ex
            if ex.status == 200:
                self._endpoints(site, ex.response_body)

    def _endpoints(self, site: SiteMap, js: str) -> None:
        """API routes mentioned in JavaScript are crawled as GET pages."""
        for path in JS_ENDPOINT.findall(js)[:50]:
            url = normalize_url(path, site.origin)
            if url and url not in site.pages and not UNSAFE_PATH.search(path):
                site.js_endpoints.append(url)
