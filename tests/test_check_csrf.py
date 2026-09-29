from tests.helpers import run_check, titles


async def test_csrf(vuln_lab, safe_lab):
    f = await run_check("csrf", vuln_lab)
    assert titles(f) == {"Forms without anti-CSRF tokens"}
    assert f[0].url.endswith("/contact")
    assert await run_check("csrf", safe_lab) == []
