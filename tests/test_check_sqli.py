from bob.checks.sqli import db_error
from tests.helpers import run_check


async def test_sqli(vuln_lab):
    f = await run_check("sqli", vuln_lab)
    assert [(x.parameter, x.url.removeprefix(vuln_lab)) for x in f] == [("id", "/item")]
    assert "error-based" in f[0].description and "SQLite" in f[0].description


async def test_parameterized_query_is_clean(safe_lab):
    assert await run_check("sqli", safe_lab) == []


def test_db_error_signatures():
    assert db_error("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server") == "MySQL"
    assert db_error("ORA-01756: quoted string not properly terminated") == "Oracle"
    assert db_error("all good") is None
