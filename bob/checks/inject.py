"""Shared plumbing for active checks: send a test value in one parameter."""
from __future__ import annotations

import re

from . import Context
from ..crawler import InjectionPoint
from ..models import Exchange

SKIP_PARAM = re.compile(r"csrf|xsrf|token|nonce|captcha|__viewstate|__eventvalidation|submit", re.I)
MAX_POINTS = 40


def targets(ctx: Context) -> list[tuple[InjectionPoint, str]]:
    """(point, parameter) pairs an active check may test.

    POST forms are only included when the user allows it, because submitting
    a real form can send emails, create records or place orders.
    """
    out = []
    for point in ctx.site.points[:MAX_POINTS]:
        if point.method == "post" and not ctx.allow_post:
            continue
        for name in point.params:
            if not SKIP_PARAM.search(name):
                out.append((point, name))
    return out


async def send(ctx: Context, point: InjectionPoint, param: str, value: str,
               append: bool = False) -> Exchange:
    params = dict(point.params)
    for k, v in params.items():          # fill empty fields so forms validate
        if not v and k != param:
            params[k] = "test"
    params[param] = (params.get(param, "") + value) if append else value
    if point.method == "post":
        return await ctx.client.post(point.url, data=params)
    return await ctx.client.get(point.url, params=params)


async def baseline(ctx: Context, point: InjectionPoint) -> Exchange:
    params = {k: (v or "test") for k, v in point.params.items()}
    if point.method == "post":
        return await ctx.client.post(point.url, data=params)
    return await ctx.client.get(point.url, params=params)


def similar(a: str, b: str, threshold: float = 0.9) -> bool:
    """Cheap similarity: shared lines over total lines, ignoring the tested value."""
    la, lb = set(a.splitlines()), set(b.splitlines())
    if not la and not lb:
        return True
    return len(la & lb) / max(len(la | lb), 1) >= threshold
