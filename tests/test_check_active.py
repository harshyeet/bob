from tests.helpers import run_check


def found(findings, lab):
    return [(x.parameter, x.url.removeprefix(lab)) for x in findings]


async def test_ssti(vuln_lab, safe_lab):
    f = await run_check("ssti", vuln_lab)
    assert found(f, vuln_lab) == [("name", "/greet")]
    assert "Jinja2" in f[0].description
    assert await run_check("ssti", safe_lab) == []


async def test_cmdi(vuln_lab, safe_lab):
    f = await run_check("cmdi", vuln_lab, cmdi_delay=1)
    assert found(f, vuln_lab) == [("host", "/ping")]
    assert await run_check("cmdi", safe_lab, cmdi_delay=1) == []


async def test_traversal(vuln_lab, safe_lab):
    f = await run_check("traversal", vuln_lab)
    assert found(f, vuln_lab) == [("file", "/download")]
    assert await run_check("traversal", safe_lab) == []


async def test_redirect(vuln_lab, safe_lab):
    f = await run_check("redirect", vuln_lab)
    assert found(f, vuln_lab) == [("next", "/go")]
    assert await run_check("redirect", safe_lab) == []


async def test_ssrf_candidates(vuln_lab):
    f = await run_check("ssrf", vuln_lab)
    assert "url=https://example.com" in f[0].evidence[0].request
