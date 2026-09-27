from tests.helpers import run_check, titles


async def test_cors(vuln_lab, safe_lab):
    f = await run_check("cors", vuln_lab)
    assert "CORS allows other sites to read responses with the user's cookies" in titles(f)
    assert any(x.url.endswith("/api/me") for x in f)
    assert await run_check("cors", safe_lab) == []


async def test_integrity(vuln_lab, safe_lab):
    f = await run_check("integrity", vuln_lab)
    assert titles(f) == {"Third-party scripts loaded without integrity checks"}
    assert "cdn.jsdelivr.net" in f[0].description
    assert await run_check("integrity", safe_lab) == []
