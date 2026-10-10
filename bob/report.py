"""Turn raw findings into a report: merge duplicates, grade, summarize, compare."""
from __future__ import annotations

from .models import OWASP, Finding

SEVERITIES = ["critical", "high", "medium", "low", "info"]
PENALTY = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}
CONFIDENCE_ORDER = {"confirmed": 0, "firm": 1, "tentative": 2}
MANUAL = {
    "A04": "Insecure design can't be detected from outside; review threat models and business logic.",
    "A09": "Logging and monitoring can't be seen from outside; check that attacks like this scan were logged and alerted on.",
}


def merge(findings: list[Finding]) -> list[Finding]:
    """One finding per issue, listing every affected URL."""
    merged: dict[str, Finding] = {}
    for f in findings:
        if f.key not in merged:
            merged[f.key] = f
            if not f.affected:
                f.affected = [f.url]
            continue
        m = merged[f.key]
        for url in f.affected or [f.url]:
            if url not in m.affected:
                m.affected.append(url)
        if len(m.evidence) < 3:
            m.evidence.extend(f.evidence[: 3 - len(m.evidence)])
    return sorted(merged.values(), key=lambda f: (f.severity.rank, CONFIDENCE_ORDER[f.confidence.value], f.title))


def counts(findings: list[dict]) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"]] += 1
    return c


def grade(findings: list[dict]) -> tuple[str, int]:
    """Letter grade and 0-100 score. Any critical issue is an F; any high caps it at C."""
    c = counts(findings)
    score = max(0, 100 - sum(PENALTY[s] * n for s, n in c.items()))
    if c["critical"]:
        letter = "F"
    elif score >= 90 and not c["high"]:
        letter = "A"
    elif score >= 75 and not c["high"]:
        letter = "B"
    elif score >= 60:
        letter = "C"
    elif score >= 40:
        letter = "D"
    else:
        letter = "F"
    return letter, score


def owasp_summary(findings: list[dict], ran: set[str]) -> list[dict]:
    rows = []
    for code, name in OWASP.items():
        hits = [f for f in findings if f["owasp"] == code]
        worst = min((SEVERITIES.index(f["severity"]) for f in hits), default=None)
        if code in MANUAL:
            status = "manual"
        elif code not in ran:
            status = "not tested"
        else:
            status = SEVERITIES[worst] if worst is not None else "pass"
        rows.append({"code": code, "name": name, "count": len(hits), "status": status,
                     "note": MANUAL.get(code, "")})
    return rows


def diff(previous: list[dict], current: list[dict]) -> dict[str, list[dict]]:
    before = {f["key"]: f for f in previous}
    after = {f["key"]: f for f in current}
    return {
        "new": [f for k, f in after.items() if k not in before],
        "fixed": [f for k, f in before.items() if k not in after],
        "unchanged": [f for k, f in after.items() if k in before],
    }
