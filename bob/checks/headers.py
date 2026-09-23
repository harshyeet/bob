"""Missing or weak security headers, and version-leaking server banners."""
from __future__ import annotations

import re

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity

HSTS_MIN = 180 * 24 * 3600


def _home(ctx: Context):
    root = ctx.scope.url("/")
    page = ctx.site.pages.get(root)
    if page and page.status == 200 and page.is_html:
        return page
    html = [p for p in ctx.site.html_pages() if p.status == 200]
    return html[0] if html else None


def _csp_problems(csp: str) -> list[str]:
    directives = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            directives[bits[0].lower()] = [b.lower() for b in bits[1:]]
    scripts = directives.get("script-src", directives.get("default-src"))
    problems = []
    if scripts is None:
        problems.append("no script-src or default-src, so scripts are not restricted")
    else:
        has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
        if "'unsafe-inline'" in scripts and not has_nonce:
            problems.append("script-src allows 'unsafe-inline', which lets injected inline scripts run")
        if "*" in scripts or "http:" in scripts or "https:" in scripts or "data:" in scripts:
            problems.append("script-src allows scripts from any host")
        if "'unsafe-eval'" in scripts:
            problems.append("script-src allows 'unsafe-eval'")
    if "object-src" not in directives and "'none'" not in directives.get("default-src", []):
        problems.append("object-src is not set to 'none'")
    return problems


@check("headers", "Security headers", "A05")
async def run(ctx: Context) -> list[Finding]:
    page = _home(ctx)
    if page is None:
        return []
    ex = page.exchange
    h = ex.response_headers
    url = page.url
    out: list[Finding] = []

    def add(title, sev, desc, fix, header, owasp="A05", cwe="CWE-693", refs=()):
        out.append(Finding("headers", title, sev, owasp, url, desc, fix, Confidence.CONFIRMED, cwe,
                           evidence=[evidence(f"Response headers of {url}", ex, headers=header)],
                           references=list(refs)))

    if ctx.scope.scheme == "https":
        hsts = h.get("strict-transport-security")
        if not hsts:
            add("Strict-Transport-Security header missing", Severity.MEDIUM,
                "Without HSTS, a visitor's first request can be sent over plain HTTP, where an attacker "
                "on the network can intercept it and strip the redirect to HTTPS.",
                "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
                [], owasp="A02", cwe="CWE-319",
                refs=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"])
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < HSTS_MIN:
                add("Strict-Transport-Security max-age is short", Severity.LOW,
                    f"HSTS is set but its max-age is under 180 days ({hsts!r}), so browsers forget it quickly.",
                    "Use a max-age of at least 31536000 (one year).", ["strict-transport-security"],
                    owasp="A02", cwe="CWE-319")

    csp = h.get("content-security-policy")
    if not csp:
        add("Content-Security-Policy header missing", Severity.LOW,
            "A Content-Security-Policy limits where scripts can load from. Without one, any cross-site "
            "scripting bug can run arbitrary JavaScript.",
            "Add a Content-Security-Policy, starting with `default-src 'self'; object-src 'none'; "
            "base-uri 'self'` and widening only what the site needs.", [],
            refs=["https://developer.mozilla.org/docs/Web/HTTP/CSP"])
    else:
        problems = _csp_problems(csp)
        if problems:
            add("Content-Security-Policy is weak", Severity.LOW,
                "The policy is present but " + "; ".join(problems) + ".",
                "Remove 'unsafe-inline' and wildcards from script-src; use nonces or hashes for inline "
                "scripts, and set object-src 'none'.", ["content-security-policy"])

    if not h.get("x-frame-options") and "frame-ancestors" not in (csp or "").lower():
        add("Page can be framed by other sites (clickjacking)", Severity.LOW,
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is set, so another site can load "
            "this page in an invisible frame and trick users into clicking on it.",
            "Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: DENY`).",
            [], cwe="CWE-1021")

    if h.get("x-content-type-options", "").lower() != "nosniff":
        add("X-Content-Type-Options header missing", Severity.LOW,
            "Without `nosniff`, browsers may guess a response's type and run an uploaded file as a script.",
            "Send `X-Content-Type-Options: nosniff` on every response.", ["x-content-type-options"])

    if not h.get("referrer-policy"):
        add("Referrer-Policy header missing", Severity.INFO,
            "Without a Referrer-Policy, full URLs (including tokens in query strings) may be sent to "
            "other sites in the Referer header. Modern browsers default to a safer policy.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin`.", [])

    leaks = {k: h[k] for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
             if k in h and re.search(r"\d", h[k])}
    if leaks:
        shown = ", ".join(f"{k}: {v}" for k, v in leaks.items())
        add("Server software versions disclosed", Severity.INFO,
            f"Response headers reveal exact software versions ({shown}). This tells attackers which "
            "known vulnerabilities to try.",
            "Remove version numbers from banners (e.g. `server_tokens off;` in nginx, "
            "`expose_php = Off` in PHP).", list(leaks), cwe="CWE-200")
    return out
