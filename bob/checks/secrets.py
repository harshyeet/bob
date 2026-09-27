"""API keys and private keys shipped to the browser, and exposed source maps."""
from __future__ import annotations

import re

from . import Context, check
from ..models import Confidence, Evidence, Finding, Severity

PATTERNS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH, ""),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b"), Severity.CRITICAL, ""),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), Severity.HIGH, ""),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), Severity.HIGH, ""),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL, ""),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.LOW,
     " Google API keys are often meant to be public (Maps, Firebase), so check it is restricted to "
     "your domains and APIs in the Google Cloud console."),
    ("SendGrid key", re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b"), Severity.HIGH, ""),
]


def mask(value: str) -> str:
    return value[:6] + "…" + value[-2:] if len(value) > 12 else value[:3] + "…"


def find_secrets(text: str) -> list[tuple[str, str, Severity, str]]:
    out = []
    for name, rx, sev, note in PATTERNS:
        for m in rx.finditer(text):
            out.append((name, m.group(0), sev, note))
    return out


@check("secrets", "Secrets in client-side code", "A02")
async def run(ctx: Context) -> list[Finding]:
    sources = {url: ex for url, ex in ctx.site.scripts.items() if ex.status == 200}
    for page in ctx.site.html_pages():
        sources.setdefault(page.url, page.exchange)

    found: dict[tuple, Finding] = {}
    for url, ex in sources.items():
        for name, value, sev, note in find_secrets(ex.response_body):
            key = (name, value)
            if key in found:
                found[key].affected.append(url)
                continue
            found[key] = Finding(
                "secrets", f"{name} exposed in client-side code", sev, "A02", url,
                f"A {name.lower()} (`{mask(value)}`) appears in {url}, which every visitor downloads." + note,
                "Revoke the key now, then move the call that needs it to the server side.",
                Confidence.FIRM, "CWE-798",
                evidence=[Evidence(f"{name} in {url}", f"GET {url}", ex.excerpt(value).replace(value, mask(value)))],
                affected=[url])

    maps = []
    for url, ex in ctx.site.scripts.items():
        m = re.search(r"//[#@] sourceMappingURL=(\S+)", ex.response_body[-500:])
        if not m or m.group(1).startswith("data:"):
            continue
        map_url = ctx.scope.url(m.group(1)) if m.group(1).startswith("/") else url.rsplit("/", 1)[0] + "/" + m.group(1)
        try:
            mex = await ctx.client.get(map_url)
        except Exception:
            continue
        if mex.status == 200 and '"sources"' in mex.response_body[:5000]:
            maps.append(map_url)
    result = list(found.values())
    if maps:
        result.append(Finding(
            "secrets", "JavaScript source maps are public", Severity.LOW, "A05", maps[0],
            "Source maps let anyone rebuild the original, unminified front-end source code, "
            "including comments and internal API routes.",
            "Don't deploy .map files to production, or restrict them to internal users.",
            Confidence.CONFIRMED, "CWE-540", affected=maps,
            evidence=[Evidence("Source map served", f"GET {maps[0]}", "HTTP 200, contains \"sources\"")]))
    return result
