from bob.checks import REGISTRY, Context, load_all
from bob.crawler import Crawler
from bob.http import Client
from bob.scope import Scope


async def run_check(check_id: str, url: str, **options):
    load_all()
    scope = Scope.for_target(url)
    await scope.pin()
    async with Client(scope, rps=500) as c:
        site = await Crawler(c).crawl()
        return await REGISTRY[check_id].fn(Context(c, site, options))


def titles(findings):
    return {f.title for f in findings}
