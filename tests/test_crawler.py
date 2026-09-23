from bob.crawler import Crawler
from bob.http import Client
from bob.scope import Scope


async def crawl(url):
    scope = Scope.for_target(url)
    await scope.pin()
    async with Client(scope, rps=500) as c:
        return await Crawler(c).crawl()


async def test_crawl_finds_pages(vuln_lab):
    site = await crawl(vuln_lab)
    paths = {u.removeprefix(vuln_lab) for u in site.pages}
    for p in ["/", "/about", "/products", "/contact", "/search", "/item?id=1"]:
        assert p in paths, p


async def test_crawl_uses_robots_sitemap_and_js(vuln_lab):
    site = await crawl(vuln_lab)
    paths = {u.removeprefix(vuln_lab) for u in site.pages}
    assert "/internal/" in paths          # from robots.txt
    assert "/api/items" in paths          # from app.js
    assert vuln_lab + "/static/app.js" in site.scripts


async def test_crawl_collects_injection_points(vuln_lab):
    site = await crawl(vuln_lab)
    points = {(p.method, p.url.removeprefix(vuln_lab), tuple(sorted(p.params))) for p in site.points}
    assert ("get", "/products", ("category",)) in points
    assert ("get", "/item", ("id",)) in points
    assert ("post", "/contact", ("email", "message")) in points
