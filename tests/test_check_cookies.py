from bob.checks.cookies import parse_set_cookie
from tests.helpers import run_check, titles


def test_parse_set_cookie():
    name, attrs = parse_set_cookie("sid=abc; Path=/; HttpOnly; SameSite=Lax")
    assert name == "sid" and "httponly" in attrs and attrs["samesite"] == "Lax"


async def test_vulnerable_cookies(vuln_lab):
    f = await run_check("cookies", vuln_lab)
    assert "Session cookie missing HttpOnly" in titles(f)
    assert all(x.parameter == "sessionid" for x in f)   # "theme" is not a session cookie


async def test_fixed_cookies(safe_lab):
    assert await run_check("cookies", safe_lab) == []
