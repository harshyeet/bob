"""Session cookies without HttpOnly, Secure or SameSite."""
from __future__ import annotations

import re

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity

SESSION_NAME = re.compile(r"sess|sid$|^sid|auth|token|jwt|remember|login|connect\.sid|"
                          r"phpsessid|jsessionid|asp\.net_sessionid|laravel_session|_session$", re.I)


def parse_set_cookie(line: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in line.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


@check("cookies", "Cookie flags", "A05")
async def run(ctx: Context) -> list[Finding]:
    https = ctx.scope.scheme == "https"
    seen: dict[str, tuple] = {}
    for page in ctx.site.pages.values():
        raw = page.exchange.response_headers.get("set-cookie")
        if not raw:
            continue
        for line in raw.split("\n"):
            name, attrs = parse_set_cookie(line)
            if name and name not in seen:
                seen[name] = (attrs, page)

    out: list[Finding] = []
    for name, (attrs, page) in seen.items():
        if not SESSION_NAME.search(name):
            continue
        ev = [evidence(f"Set-Cookie for {name} on {page.url}", page.exchange, headers=["set-cookie"])]
        problems = []
        if "httponly" not in attrs:
            problems.append(("missing HttpOnly", Severity.MEDIUM,
                             "JavaScript can read it, so any cross-site scripting bug can steal the session."))
        if https and "secure" not in attrs:
            problems.append(("missing Secure", Severity.MEDIUM,
                             "Browsers may send it over plain HTTP, where it can be intercepted."))
        samesite = attrs.get("samesite", "").lower()
        if samesite == "none" and "secure" not in attrs:
            problems.append(("SameSite=None without Secure", Severity.LOW,
                             "Browsers reject or ignore this combination."))
        elif not samesite:
            problems.append(("no SameSite attribute", Severity.LOW,
                             "It is sent on some cross-site requests, which helps cross-site request "
                             "forgery. Most browsers now default to Lax, but older ones do not."))
        for label, sev, why in problems:
            out.append(Finding(
                "cookies", f"Session cookie {label}", sev, "A05", page.url,
                f"The cookie `{name}` looks like a session cookie and is set {label}. {why}",
                "Set session cookies with `HttpOnly; Secure; SameSite=Lax` (or Strict).",
                Confidence.CONFIRMED, "CWE-1004" if "HttpOnly" in label else "CWE-614",
                parameter=name, evidence=ev))
    return out
