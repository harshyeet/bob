import datetime as dt

from bob.checks.tls import cert_problems
from tests.helpers import run_check

NOW = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)


def test_expired():
    assert cert_problems({"notAfter": "Dec  1 00:00:00 2026 GMT"}, NOW)[0][0] == "TLS certificate has expired"


def test_expires_soon():
    assert cert_problems({"notAfter": "Jan  2 00:00:00 2027 GMT"}, NOW)[0][0] == "TLS certificate expires soon"


def test_fine():
    assert cert_problems({"notAfter": "Jun  1 00:00:00 2027 GMT"}, NOW) == []


async def test_skipped_for_http(vuln_lab):
    assert await run_check("tls", vuln_lab) == []
