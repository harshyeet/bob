"""Outdated software with known CVEs (OWASP A06)."""
from __future__ import annotations

import re

import httpx

from . import Context, check
from ..cve.detect import detect
from ..cve.vulndb import LookupError_, Vuln
from ..models import Confidence, Evidence, Finding, Severity


def vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v))


def upgrade_target(current: str, vulns: list[Vuln]) -> str | None:
    """Smallest version that fixes every listed vulnerability, when known."""
    needed = []
    for v in vulns:
        newer = sorted((f for f in v.fixed if vkey(f) > vkey(current)), key=vkey)
        if newer:
            needed.append(newer[0])
    return max(needed, key=vkey) if needed else None


SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
       "low": Severity.LOW}


@check("components", "Vulnerable components", "A06")
async def run(ctx: Context) -> list[Finding]:
    detector = detect(ctx.site)
    ctx.software = list(detector.found.values())
    if ctx.vulndb is None:
        return []
    out = []
    for sw in ctx.software:
        try:
            vulns = await ctx.vulndb.for_software(sw)
        except (httpx.HTTPError, LookupError_) as e:
            sw.notes.append(f"Vulnerability lookup failed ({e}); check this version by hand.")
            continue
        if not vulns:
            continue
        await ctx.vulndb.enrich(vulns, sw.notes)
        vulns.sort(key=lambda v: v.priority)
        sw.vulns = [v.to_dict() for v in vulns]
        worst = min((SEV.get(v.severity, Severity.MEDIUM) for v in vulns), key=lambda s: s.rank)
        kev = [v for v in vulns if v.kev]
        if kev and worst.rank > Severity.HIGH.rank:
            worst = Severity.HIGH
        target = upgrade_target(sw.version, vulns)
        top = "; ".join(f"{v.id} ({v.severity}{', exploited in the wild' if v.kev else ''})" for v in vulns[:3])
        desc = (f"{sw.name} {sw.version} is affected by {len(vulns)} known vulnerabilit"
                f"{'y' if len(vulns) == 1 else 'ies'}. Most urgent: {top}.")
        if kev:
            desc += (" One of them is" if len(kev) == 1 else f" {len(kev)} of them are") + " in CISA's list of vulnerabilities exploited in the wild."
        if sw.notes:
            desc += " Note: " + " ".join(sw.notes)
        backported = any("backports" in n for n in sw.notes)
        out.append(Finding(
            "components", f"{sw.name} {sw.version} has known vulnerabilities", worst, "A06",
            ctx.scope.origin + "/", desc,
            (f"Upgrade {sw.name} to {target} or later." if target else f"Upgrade {sw.name} to the latest release.")
            + " Then check the vendor's advisories for anything that needs configuration changes.",
            Confidence.TENTATIVE if backported else sw.confidence, "CWE-1104", parameter=sw.name,
            evidence=[Evidence("How the version was identified", "\n".join(sw.evidence))],
            cves=sw.vulns, references=[v.url for v in vulns[:5]]))
    return out
