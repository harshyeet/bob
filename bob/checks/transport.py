"""Pages, forms and resources sent over plain HTTP."""
from __future__ import annotations

from urllib.parse import urlsplit

from . import Context, check, evidence
from ..models import Confidence, Evidence, Finding, Severity
from ..scope import normalize_url
from ..verify import is_local


@check("transport", "HTTPS usage", "A02")
async def run(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    host = ctx.scope.host
    if ctx.scope.scheme == "http":
        if is_local(host):
            return []  # local labs are plain HTTP by design
        password_pages = [p.url for p in ctx.site.html_pages() if p.parsed and
                          any(f.has_password for f in p.parsed.forms)]
        out.append(Finding(
            "transport", "Site is served over plain HTTP", Severity.HIGH if password_pages else Severity.MEDIUM,
            "A02", ctx.scope.origin + "/",
            "Everything, including " + ("the login form's passwords and " if password_pages else "")
            + "session cookies, travels unencrypted and can be read or changed by anyone on the network.",
            "Serve the site over HTTPS (Let's Encrypt certificates are free) and redirect HTTP to it.",
            Confidence.CONFIRMED, "CWE-319", affected=password_pages))
        return out

    # HTTPS site: does plain HTTP redirect to HTTPS?
    try:
        ex = await ctx.client.get(f"http://{urlsplit(ctx.scope.origin).netloc.split(':')[0]}/")
        loc = ex.response_headers.get("location", "")
        if ex.status == 200 or (ex.status in (301, 302, 307, 308) and not loc.startswith("https://")):
            out.append(Finding(
                "transport", "HTTP is not redirected to HTTPS", Severity.MEDIUM, "A02", ex.url,
                "The site still answers over plain HTTP without sending visitors to HTTPS, so people who "
                "type the address or follow old links use an unencrypted connection.",
                "Redirect every HTTP request to HTTPS with a 301, and add HSTS.",
                Confidence.CONFIRMED, "CWE-319", evidence=[evidence("Plain HTTP request", ex, headers=["location"])]))
    except Exception:
        pass  # port 80 closed is fine

    mixed: dict[str, list[str]] = {}
    insecure_forms: list[str] = []
    for page in ctx.site.html_pages():
        if not page.parsed or not page.url.startswith("https://"):
            continue
        for s in page.parsed.scripts:
            if s.src and s.src.startswith("http://"):
                mixed.setdefault(page.url, []).append(s.src)
        for href, _ in page.parsed.stylesheets:
            if href.startswith("http://"):
                mixed.setdefault(page.url, []).append(href)
        for form in page.parsed.forms:
            action = normalize_url(form.action or page.url, page.url) or ""
            if action.startswith("http://"):
                insecure_forms.append(f"{page.url} -> {action}")
    if mixed:
        first = next(iter(mixed))
        out.append(Finding(
            "transport", "HTTPS pages load scripts or styles over HTTP (mixed content)", Severity.MEDIUM, "A02",
            first, "Scripts or stylesheets are fetched over plain HTTP from HTTPS pages. Browsers block most "
            "of these, but where they don't, a network attacker can replace them with their own code.",
            "Load every resource over HTTPS.", Confidence.CONFIRMED, "CWE-311", affected=list(mixed),
            evidence=[Evidence("Insecure resources", "\n".join(f"{p}: {', '.join(r)}" for p, r in mixed.items()))]))
    if insecure_forms:
        out.append(Finding(
            "transport", "Forms submit over plain HTTP", Severity.HIGH, "A02", insecure_forms[0].split(" ")[0],
            "Forms on HTTPS pages send their data to an http:// address, so whatever users type is sent "
            "unencrypted.", "Point form actions at https:// URLs.", Confidence.CONFIRMED, "CWE-319",
            evidence=[Evidence("Form actions", "\n".join(insecure_forms))]))
    return out
