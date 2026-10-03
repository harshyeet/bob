"""Server-side template injection, found with arithmetic and fingerprinted.

The probes only ask the template engine to multiply two numbers. If the
product appears, a follow-up tells engines apart by how they treat
`7*'7'` (Jinja2 repeats the string, Twig multiplies).
"""
from __future__ import annotations

from . import Context, check, evidence
from .inject import send, targets
from ..models import Confidence, Finding, Severity

A, B = 1337, 7
PRODUCT = str(A * B)
SYNTAXES = [
    ("{{%d*%d}}", "Jinja2, Twig, Nunjucks or similar"),
    ("${%d*%d}", "Freemarker, Velocity, Thymeleaf or JSP EL"),
    ("<%%= %d*%d %%>", "ERB or EJS"),
    ("#{%d*%d}", "Pug, Slim or Ruby string interpolation"),
    ("{%d*%d}", "Smarty"),
]


async def fingerprint(ctx, point, param, syntax: str) -> str | None:
    if not syntax.startswith("{{"):
        return None
    m = ctx.marker()
    try:
        ex = await send(ctx, point, param, m + "{{7*'7'}}" + m)
    except Exception:
        return None
    if f"{m}7777777{m}" in ex.response_body:
        return "Jinja2"
    if f"{m}49{m}" in ex.response_body:
        return "Twig"
    return None


@check("ssti", "Server-side template injection", "A03", active=True)
async def run(ctx: Context) -> list[Finding]:
    out = []
    for point, param in targets(ctx):
        for syntax, family in SYNTAXES:
            m = ctx.marker()
            probe = m + (syntax % (A, B)) + m
            try:
                ex = await send(ctx, point, param, probe)
            except Exception:
                break
            if f"{m}{PRODUCT}{m}" not in ex.response_body:
                continue
            engine = await fingerprint(ctx, point, param, syntax)
            out.append(Finding(
                "ssti", "Server-side template injection", Severity.CRITICAL, "A03", point.url,
                f"The `{param}` parameter is evaluated as a template: `{syntax % (A, B)}` came back as "
                f"`{PRODUCT}`. Engine: {engine or family}. Template injection usually lets an attacker run "
                "code on the server.",
                "Never build templates from user input. Pass input to the template as data "
                "(`render(template, name=value)`), not as part of the template string.",
                Confidence.CONFIRMED, "CWE-1336", parameter=param,
                evidence=[evidence(f"{A}*{B} was calculated by the server", ex, f"{m}{PRODUCT}{m}")],
                affected=[point.page]))
            break
    return out
