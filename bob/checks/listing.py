"""Directory listings left switched on."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity

LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|\[To Parent Directory\]|"
                     r"<title>Directory listing for /", re.I)


def _dirs(ctx: Context) -> set[str]:
    """Folders worth asking about: every parent folder of a crawled URL."""
    dirs = set()
    for url in list(ctx.site.pages) + list(ctx.site.scripts):
        path = urlsplit(url).path
        parts = path.split("/")[1:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/" + "/".join(parts[:i]) + "/")
    return dirs


@check("listing", "Directory listing", "A01")
async def run(ctx: Context) -> list[Finding]:
    found = []
    for page in ctx.site.pages.values():
        if page.status == 200 and LISTING.search(page.exchange.response_body[:4000]):
            found.append(page.exchange)
    crawled = set(ctx.site.pages)
    for d in sorted(_dirs(ctx))[:40]:
        url = ctx.scope.url(d)
        if url in crawled:
            continue
        try:
            ex = await ctx.client.get(url)
        except Exception:
            continue
        if ex.status == 200 and LISTING.search(ex.response_body[:4000]):
            found.append(ex)
    if not found:
        return []
    return [Finding(
        "listing", "Directory listing enabled", Severity.MEDIUM, "A01", found[0].url,
        "The web server lists the files in a folder when there is no index page. Attackers use this to "
        "find backups, uploads and files that were never meant to be linked.",
        "Turn off auto-indexing (`autoindex off;` in nginx, `Options -Indexes` in Apache).",
        Confidence.CONFIRMED, "CWE-548",
        evidence=[evidence("Folder listing returned", ex, "Index of") for ex in found[:3]],
        affected=[ex.url for ex in found])]
