"""Third-party scripts loaded without Subresource Integrity."""
from __future__ import annotations

from urllib.parse import urlsplit

from . import Context, check
from ..models import Confidence, Evidence, Finding, Severity


@check("integrity", "Subresource integrity", "A08")
async def run(ctx: Context) -> list[Finding]:
    missing: dict[str, list[str]] = {}
    for page_url, src, integrity in ctx.site.external_scripts:
        if not integrity:
            missing.setdefault(src, []).append(page_url)
    if not missing:
        return []
    hosts = sorted({urlsplit(s).hostname or "?" for s in missing})
    lines = [f'<script src="{src}">  (on {pages[0]})' for src, pages in missing.items()]
    return [Finding(
        "integrity", "Third-party scripts loaded without integrity checks", Severity.LOW, "A08",
        next(iter(missing.values()))[0],
        f"{len(missing)} script(s) from {', '.join(hosts)} are loaded without an `integrity` attribute. "
        "If one of those hosts is compromised, the attacker's code runs on this site with full access "
        "to its pages and users. This is how Magecart card-skimming attacks work.",
        "Add `integrity=\"sha384-…\" crossorigin=\"anonymous\"` to third-party script tags, or host the "
        "files yourself.",
        Confidence.CONFIRMED, "CWE-353",
        evidence=[Evidence("Script tags without integrity", "\n".join(lines[:10]))],
        affected=list(missing))]
