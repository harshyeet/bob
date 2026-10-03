"""Parameters that take URLs: candidates for server-side request forgery.

bob does not try to make the target fetch anything. Proving SSRF needs a
server that records incoming requests, and making a production site call out
can have side effects. These are listed for manual testing.
"""
from __future__ import annotations

import re

from . import Context, check
from ..models import Confidence, Evidence, Finding, Severity

URL_PARAM = re.compile(r"url|uri|link|src|feed|webhook|callback|fetch|proxy|image_?url|avatar|"
                       r"host|domain|site|endpoint|api", re.I)


@check("ssrf", "SSRF candidates", "A10")
async def run(ctx: Context) -> list[Finding]:
    hits = []
    for point in ctx.site.points:
        for name, value in point.params.items():
            if URL_PARAM.search(name) or re.match(r"https?://", value or ""):
                hits.append(f"{point.method.upper()} {point.url}  {name}={value[:60]}")
    if not hits:
        return []
    hits = list(dict.fromkeys(hits))
    return [Finding(
        "ssrf", "Parameters that accept URLs (check for SSRF manually)", Severity.INFO, "A10",
        ctx.scope.origin + "/",
        f"{len(hits)} parameter(s) look like they take a URL or hostname. If the server fetches that "
        "address, an attacker may be able to reach internal services or cloud metadata (SSRF). bob "
        "doesn't test this automatically.",
        "If the server fetches user-supplied URLs, allow only expected hosts and schemes, resolve the "
        "name and block private and link-local addresses, and don't follow redirects.",
        Confidence.TENTATIVE, "CWE-918", evidence=[Evidence("Candidate parameters", "\n".join(hits[:15]))])]
