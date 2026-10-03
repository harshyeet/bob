from tests.helpers import run_check


async def test_xss_found_and_confirmed(vuln_lab):
    f = await run_check("xss", vuln_lab)
    # /greet is also XSS: its template-injection bug echoes input unescaped.
    assert sorted((x.parameter, x.url.removeprefix(vuln_lab)) for x in f) == [("name", "/greet"), ("q", "/search")]
    assert all(x.confidence.value == "confirmed" for x in f)


async def test_escaped_output_is_clean(safe_lab):
    assert await run_check("xss", safe_lab) == []


async def test_post_forms_skipped_by_default(vuln_lab):
    # /contact is a POST form; it must not be submitted unless allowed
    from bob.checks import Context, load_all
    from bob.checks.inject import targets
    from bob.crawler import Crawler
    from bob.http import Client
    from bob.scope import Scope
    load_all()
    scope = Scope.for_target(vuln_lab)
    await scope.pin()
    async with Client(scope, rps=500) as c:
        site = await Crawler(c).crawl()
        assert all(p.method == "get" for p, _ in targets(Context(c, site)))
        assert any(p.method == "post" for p, _ in targets(Context(c, site, {"allow_post": True})))
