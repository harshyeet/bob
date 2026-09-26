from bob.checks.errors import find_signatures
from tests.helpers import run_check, titles


async def test_listing(vuln_lab, safe_lab):
    f = await run_check("listing", vuln_lab)
    assert titles(f) == {"Directory listing enabled"}
    assert f[0].url.endswith("/uploads/")
    assert await run_check("listing", safe_lab) == []


async def test_errors_not_on_normal_pages(safe_lab):
    assert await run_check("errors", safe_lab) == []


def test_error_signatures():
    assert find_signatures("Traceback (most recent call last):\n  File x") == ["Python traceback"]
    assert find_signatures("<b>Fatal error</b>: Uncaught Error in /var/www/a.php on line <b>3</b>") == ["PHP error"]
    assert find_signatures("<p>Hello</p>") == []
