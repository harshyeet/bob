"""OS command injection, detected by timing a harmless `sleep`.

A parameter is reported only if two delays of different lengths each slow the
response by about that much, which rules out a slow page or network jitter.
"""
from __future__ import annotations

from . import Context, check, evidence
from .inject import baseline, send, targets
from ..models import Confidence, Finding, Severity

TEMPLATES = [";sleep {n};", "|sleep {n}", "&&sleep {n}&&", "$(sleep {n})", "`sleep {n}`", "\nsleep {n}\n"]


@check("cmdi", "OS command injection", "A03", active=True)
async def run(ctx: Context) -> list[Finding]:
    delay = float(ctx.options.get("cmdi_delay", 3))
    out = []
    for point, param in targets(ctx):
        try:
            base = await baseline(ctx, point)
        except Exception:
            continue
        normal = base.elapsed
        for tpl in TEMPLATES:
            try:
                slow = await send(ctx, point, param, tpl.format(n=int(delay)), append=True)
            except Exception:
                break
            if slow.elapsed < normal + delay * 0.9:
                continue
            # Confirm with twice the delay.
            try:
                slower = await send(ctx, point, param, tpl.format(n=int(delay * 2)), append=True)
            except Exception:
                break
            if slower.elapsed < normal + delay * 1.8:
                continue
            out.append(Finding(
                "cmdi", "OS command injection", Severity.CRITICAL, "A03", point.url,
                f"The `{param}` parameter is passed to a system shell. Appending `{tpl.strip().format(n=int(delay))}` "
                f"delayed the response by {slow.elapsed - normal:.1f}s, and doubling the sleep doubled the "
                "delay. An attacker can run any command on the server.",
                "Don't call a shell with user input. Use library functions instead, or pass arguments "
                "as a list (`subprocess.run([...], shell=False)`) after validating them against an allow-list.",
                Confidence.CONFIRMED, "CWE-78", parameter=param,
                evidence=[evidence(f"Baseline response took {normal:.2f}s", base),
                          evidence(f"sleep {int(delay)} took {slow.elapsed:.2f}s", slow),
                          evidence(f"sleep {int(delay * 2)} took {slower.elapsed:.2f}s", slower)],
                affected=[point.page]))
            break
    return out
