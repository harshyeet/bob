from bob.checks.secrets import find_secrets, mask
from tests.helpers import run_check, titles


async def test_secrets(vuln_lab, safe_lab):
    f = await run_check("secrets", vuln_lab)
    assert {"AWS access key exposed in client-side code", "JavaScript source maps are public"} <= titles(f)
    aws = next(x for x in f if x.title.startswith("AWS"))
    assert "AKIAIOSFODNN7EXAMPLE" not in aws.evidence[0].response   # masked in the report
    assert await run_check("secrets", safe_lab) == []


def test_secret_patterns():
    assert find_secrets("x = 'ghp_" + "a" * 36 + "'")[0][0] == "GitHub token"
    assert find_secrets("nothing here AKIA123") == []
    assert mask("AKIAIOSFODNN7EXAMPLE") == "AKIAIO…LE"


async def test_transport_skips_local_http(vuln_lab):
    assert await run_check("transport", vuln_lab) == []
