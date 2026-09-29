"""Reflected cross-site scripting, detected with harmless markers.

The probe is a random marker followed by characters that HTML needs escaped.
If they come back unescaped in an HTML response, a second, different marker
in a tag is sent to confirm. Nothing that executes is ever sent.
"""
from __future__ import annotations

from . import Context, check, evidence
from .inject import send, targets
from ..models import Confidence, Finding, Severity


@check("xss", "Reflected cross-site scripting", "A03", active=True)
async def run(ctx: Context) -> list[Finding]:
    out = []
    for point, param in targets(ctx):
        m = ctx.marker()
        probe = f"{m}\"'<>"
        try:
            ex = await send(ctx, point, param, probe)
        except Exception:
            continue
        ct = ex.response_headers.get("content-type", "")
        if "html" not in ct or probe not in ex.response_body:
            continue
        m2 = ctx.marker()
        tag = f"<{m2} x=1>"
        try:
            ex2 = await send(ctx, point, param, tag)
        except Exception:
            continue
        confirmed = tag in ex2.response_body
        out.append(Finding(
            "xss", "Reflected cross-site scripting (XSS)", Severity.HIGH, "A03", point.url,
            f"The `{param}` parameter is copied into the page without HTML-escaping. A crafted link can "
            "run the attacker's JavaScript in the victim's browser, as the victim, on this site.",
            "Escape output for its context (most template engines do this by default; check for "
            "`|safe`, `{!! !!}`, `dangerouslySetInnerHTML` and string concatenation), and add a "
            "Content-Security-Policy as a second layer.",
            Confidence.CONFIRMED if confirmed else Confidence.FIRM, "CWE-79", parameter=param,
            evidence=[evidence("Special characters reflected unescaped", ex, probe)] +
                     ([evidence("Injected tag reflected intact", ex2, tag)] if confirmed else []),
            affected=[point.page]))
    return out
