from bob.checks.exposure import redact
from tests.helpers import run_check, titles


async def test_vulnerable_exposure(vuln_lab):
    f = await run_check("exposure", vuln_lab)
    t = titles(f)
    assert {"Git repository exposed", "Environment file (.env) exposed", "phpinfo() page exposed"} <= t
    git = next(x for x in f if x.title == "Git repository exposed")
    assert len(git.affected) == 2          # HEAD and config grouped into one finding
    env = next(x for x in f if x.title.startswith("Environment"))
    assert "lab-not-a-real-password" not in env.evidence[0].response


async def test_soft_404_is_not_a_finding(safe_lab):
    assert await run_check("exposure", safe_lab) == []


def test_redact():
    assert redact("DB_PASSWORD=hunter2\nDEBUG=1") == "DB_PASSWORD=hun…[redacted]\nDEBUG=1"
