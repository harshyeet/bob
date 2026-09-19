import pytest

from bob.config import Settings
from bob.http import BudgetExceeded, Client, OutOfScope
from bob.scope import Scope


async def make(url, **cfg):
    scope = Scope.for_target(url)
    await scope.pin()
    return Client(scope, Settings(**cfg), rps=200)


async def test_get_records_exchange(vuln_lab):
    async with await make(vuln_lab) as c:
        ex = await c.get(vuln_lab + "/about")
    assert ex.status == 200
    assert "About us" in ex.response_body
    assert ex.request_headers["Host"].startswith("127.0.0.1")
    assert "content-type" in ex.response_headers


async def test_refuses_out_of_scope(vuln_lab):
    async with await make(vuln_lab) as c:
        with pytest.raises(OutOfScope):
            await c.get("http://example.com/")
    assert c.sent == 0


async def test_request_budget(vuln_lab):
    async with await make(vuln_lab, max_requests=2) as c:
        await c.get(vuln_lab + "/")
        await c.get(vuln_lab + "/")
        with pytest.raises(BudgetExceeded):
            await c.get(vuln_lab + "/")


async def test_rate_limit(vuln_lab):
    import time
    scope = Scope.for_target(vuln_lab)
    await scope.pin()
    async with Client(scope, Settings(), rps=10) as c:
        start = time.monotonic()
        for _ in range(4):
            await c.get(vuln_lab + "/")
        assert time.monotonic() - start >= 0.29


async def test_body_cap(vuln_lab):
    async with await make(vuln_lab, max_body=50) as c:
        ex = await c.get(vuln_lab + "/")
    assert len(ex.response_body) <= 50


async def test_keeps_every_set_cookie(vuln_lab):
    async with await make(vuln_lab) as c:
        ex = await c.get(vuln_lab + "/session")
    cookies = ex.response_headers["set-cookie"].split("\n")
    assert len(cookies) == 2
