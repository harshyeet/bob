"""Open redirects: links on this site that send visitors to any other site."""
from __future__ import annotations

import re

from . import Context, check, evidence
from .inject import send, targets
from ..models import Confidence, Finding, Severity

REDIRECT_PARAM = re.compile(r"^(next|url|redirect|redirect_?ur[il]|return|return_?to|returnurl|dest|"
                            r"destination|continue|goto|go|r|u|target|to|out|link|forward|callback)$", re.I)
TARGET = "https://bob-redirect-test.invalid/"


def redirects_to_target(ex) -> bool:
    if ex.status in (301, 302, 303, 307, 308):
        loc = ex.response_headers.get("location", "")
        return loc.startswith((TARGET, "//bob-redirect-test.invalid"))
    body = ex.response_body[:5000].lower()
    return ("bob-redirect-test.invalid" in body and
            bool(re.search(r"http-equiv=[\"']?refresh[^>]+bob-redirect-test\.invalid|"
                           r"location(?:\.href)?\s*=\s*[\"']https://bob-redirect-test", body)))


@check("redirect", "Open redirect", "A01", active=True)
async def run(ctx: Context) -> list[Finding]:
    out = []
    for point, param in targets(ctx):
        value = point.params.get(param, "")
        if not (REDIRECT_PARAM.match(param) or value.startswith(("http://", "https://", "/"))):
            continue
        for probe in (TARGET, "//bob-redirect-test.invalid/"):
            try:
                ex = await send(ctx, point, param, probe)
            except Exception:
                break
            if redirects_to_target(ex):
                out.append(Finding(
                    "redirect", "Open redirect", Severity.MEDIUM, "A01", point.url,
                    f"The `{param}` parameter sends visitors to any website. Phishers use links like this "
                    "because they start with your trusted domain. It can also leak OAuth tokens.",
                    "Only redirect to relative paths or to an allow-list of hosts; reject values starting "
                    "with `//` or a scheme.",
                    Confidence.CONFIRMED, "CWE-601", parameter=param,
                    evidence=[evidence(f"{param}={probe} redirects off-site", ex, headers=["location"])],
                    affected=[point.page]))
                break
    return out
