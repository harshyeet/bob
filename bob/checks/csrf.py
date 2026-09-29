"""State-changing forms with no anti-CSRF token."""
from __future__ import annotations

import re

from . import Context, check
from ..models import Confidence, Evidence, Finding, Severity

TOKEN_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity|__requestverificationtoken|_wpnonce", re.I)
SEARCH_FORM = re.compile(r"search|query|^q$|^s$", re.I)


@check("csrf", "Cross-site request forgery", "A01")
async def run(ctx: Context) -> list[Finding]:
    strict_cookies = "samesite=strict" in " ".join(
        p.exchange.response_headers.get("set-cookie", "").lower() for p in ctx.site.pages.values())
    if strict_cookies:
        return []
    weak = []
    for page_url, form in ctx.site.forms:
        if form.method != "post":
            continue
        names = [f.name for f in form.fields]
        if any(TOKEN_NAME.search(n) for n in names):
            continue
        if names and all(SEARCH_FORM.search(n) for n in names):
            continue
        weak.append((page_url, form.action or page_url, names))
    if not weak:
        return []
    return [Finding(
        "csrf", "Forms without anti-CSRF tokens", Severity.MEDIUM, "A01", weak[0][0],
        f"{len(weak)} POST form(s) have no anti-CSRF token. If the site relies on cookies to identify "
        "users, another website can submit these forms on a logged-in visitor's behalf.",
        "Add a per-session random token to every state-changing form and check it on the server "
        "(most frameworks have this built in), and set session cookies to SameSite=Lax.",
        Confidence.TENTATIVE, "CWE-352",
        evidence=[Evidence("Forms without a token field",
                           "\n".join(f"{p}: action={a} fields={', '.join(n)}" for p, a, n in weak[:10]))],
        affected=list(dict.fromkeys(p for p, _, _ in weak)))]
