"""CORS policies that let other websites read responses as the logged-in user."""
from __future__ import annotations

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity

EVIL = "https://bob-cors-test.invalid"


def _targets(ctx: Context) -> list[str]:
    urls = [ctx.scope.url("/")]
    for page in ctx.site.pages.values():
        ct = page.content_type
        if page.status == 200 and ("json" in ct or "/api" in page.url):
            urls.append(page.url)
    return list(dict.fromkeys(urls))[:8]


@check("cors", "CORS policy", "A01")
async def run(ctx: Context) -> list[Finding]:
    host = ctx.scope.host
    origins = [
        (EVIL, "any origin"),
        ("null", "the `null` origin (sandboxed iframes, local files)"),
        (f"{ctx.scope.scheme}://{host}.bob-cors-test.invalid", "origins that merely start with this domain"),
    ]
    out: dict[tuple, Finding] = {}
    for url in _targets(ctx):
        for origin, label in origins:
            try:
                ex = await ctx.client.get(url, headers={"Origin": origin})
            except Exception:
                continue
            allowed = ex.response_headers.get("access-control-allow-origin", "")
            creds = ex.response_headers.get("access-control-allow-credentials", "").lower() == "true"
            if allowed != origin:
                continue
            sev = Severity.HIGH if creds else Severity.LOW
            title = ("CORS allows other sites to read responses with the user's cookies" if creds
                     else "CORS reflects arbitrary origins")
            key = (title, label)
            if key in out:
                out[key].affected.append(url)
                continue
            out[key] = Finding(
                "cors", title, sev, "A01", url,
                f"The server echoes back {label} in Access-Control-Allow-Origin"
                + (" and allows credentials, so any website a logged-in user visits can read this "
                   "response, including private data and CSRF tokens." if creds else
                   ". Without credentials this only exposes public data, but it shows the allow-list "
                   "is not being checked."),
                "Compare the Origin header against an exact allow-list of trusted origins; never "
                "reflect it, and never allow `null`.",
                Confidence.CONFIRMED, "CWE-942", parameter="Origin",
                evidence=[evidence(f"Origin: {origin}", ex,
                                   headers=["access-control-allow-origin", "access-control-allow-credentials"])],
                affected=[url])
    return list(out.values())
