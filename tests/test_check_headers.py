from bob.checks.headers import _csp_problems
from tests.helpers import run_check, titles


async def test_vulnerable_lab_headers(vuln_lab):
    t = titles(await run_check("headers", vuln_lab))
    assert "Content-Security-Policy header missing" in t
    assert "Page can be framed by other sites (clickjacking)" in t
    assert "X-Content-Type-Options header missing" in t
    assert "Server software versions disclosed" in t
    # HSTS only matters over HTTPS
    assert not any("Strict-Transport" in x for x in t)


async def test_fixed_lab_headers(safe_lab):
    assert await run_check("headers", safe_lab) == []


def test_csp_analysis():
    assert _csp_problems("default-src 'self'; object-src 'none'") == []
    assert any("unsafe-inline" in p for p in _csp_problems("script-src 'self' 'unsafe-inline'"))
    assert not any("unsafe-inline" in p for p in
                   _csp_problems("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'"))
    assert any("any host" in p for p in _csp_problems("script-src *; object-src 'none'"))
