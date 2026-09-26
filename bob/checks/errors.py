"""Stack traces, debug pages and database errors shown to visitors."""
from __future__ import annotations

import re

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity

SIGNATURES = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Werkzeug debugger", re.compile(r"Werkzeug Debugger|__debugger__")),
    ("Django debug page", re.compile(r"You're seeing this error because you have <code>DEBUG = True")),
    ("Laravel/Ignition debug page", re.compile(r"Ignition|Whoops! There was an error|laravel\.log")),
    ("PHP error", re.compile(r"<b>(?:Fatal error|Warning|Parse error|Notice)</b>:.{0,200} on line <b>\d+")),
    ("ASP.NET error page", re.compile(r"Server Error in '/' Application|Stack Trace:</b>|YSOD")),
    ("Java stack trace", re.compile(r"(?:java|javax|org\.springframework)\.[\w.$]+(?:Exception|Error)"
                                    r"[\s\S]{0,300}\bat [\w.$]+\(")),
    ("Node.js stack trace", re.compile(r"at [\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)")),
    ("Ruby on Rails error page", re.compile(r"Action Controller: Exception caught")),
]


def find_signatures(body: str) -> list[str]:
    return [name for name, rx in SIGNATURES if rx.search(body)]


@check("errors", "Verbose errors", "A05")
async def run(ctx: Context) -> list[Finding]:
    hits: dict[str, list] = {}
    for page in ctx.site.pages.values():
        for name in find_signatures(page.exchange.response_body[:100000]):
            hits.setdefault(name, []).append(page.exchange)
    # Ask for something malformed once: error handling is often only wrong on errors.
    try:
        ex = await ctx.client.get(ctx.scope.url("/%ff%fe%00.bob"))
        for name in find_signatures(ex.response_body[:100000]):
            hits.setdefault(name, []).append(ex)
    except Exception:
        pass
    out = []
    for name, exs in hits.items():
        out.append(Finding(
            "errors", f"Detailed error shown to visitors ({name})", Severity.MEDIUM, "A05", exs[0].url,
            f"A {name} is shown in the response. It reveals file paths, code, library versions and "
            "sometimes configuration values. Debug pages like Werkzeug's can even run code.",
            "Turn off debug mode in production and show a generic error page; log details server-side.",
            Confidence.CONFIRMED, "CWE-209",
            evidence=[evidence(f"{name} in response", e) for e in exs[:2]],
            affected=list(dict.fromkeys(e.url for e in exs))))
    return out
