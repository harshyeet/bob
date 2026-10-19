import re

import pytest
from fastapi.testclient import TestClient

from bob.config import Settings
from bob.db import Database
from bob.scanner import Scanner
from bob.web.app import create_app

RECORDS: dict[str, list[str]] = {}


async def fake_dns(name):
    return RECORDS.get(name, [])


@pytest.fixture
def app():
    db = Database(":memory:")
    cfg = Settings(max_requests_per_second=1000)
    return create_app(cfg, db, Scanner(db, cfg, vulndb_factory=lambda: None, txt_lookup=fake_dns))


@pytest.fixture
def client(app):
    return TestClient(app, base_url="http://127.0.0.1")


def token(app):
    return app.state.csrf


def test_dashboard(client):
    r = client.get("/")
    assert r.status_code == 200 and "getting started" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]


def test_rejects_other_hosts(app):
    c = TestClient(app, base_url="http://attacker.example")
    assert c.get("/").status_code == 421


def test_post_needs_csrf_token(client):
    assert client.post("/domains", data={"name": "example.com"}).status_code == 403


def test_cross_origin_post_refused(app, client):
    r = client.post("/domains", data={"name": "example.com", "token": token(app)},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_domain_verification_flow(app, client):
    r = client.post("/domains", data={"name": "Example.com", "token": token(app)}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/domains").text
    value = re.search(r"bob-verify=[0-9a-f]{32}", page).group(0)
    assert "_bob-verify.example.com" in page

    r = client.post("/domains/example.com/verify", data={"token": token(app)})
    assert "No matching TXT record" in r.text

    RECORDS["_bob-verify.example.com"] = [value]
    client.post("/domains/example.com/verify", data={"token": token(app)})
    assert app.state.db.domain("example.com")["verified_at"]


def test_scan_requires_confirmation_and_verification(app, client):
    r = client.post("/scans", data={"target": "https://unverified.example", "token": token(app)})
    assert "Confirm that you own" in r.text
    r = client.post("/scans", data={"target": "https://unverified.example", "confirm": "true", "token": token(app)})
    assert "not covered by a verified domain" in r.text


def test_scan_lab_and_view_report(app, vuln_lab):
    with TestClient(app, base_url="http://127.0.0.1") as c:
        r = c.post("/scans", data={"target": vuln_lab, "mode": "quick", "confirm": "true",
                                   "rps": "1000", "token": token(app)}, follow_redirects=False)
        sid = int(r.headers["location"].rsplit("/", 1)[1])
        import time
        for _ in range(200):
            if app.state.db.scan(sid)["status"] not in ("queued", "running"):
                break
            time.sleep(0.05)
        page = c.get(f"/scans/{sid}").text
        assert "Git repository exposed" in page and "OWASP Top 10" in page
        export = c.get(f"/scans/{sid}/export")
        assert "attachment" in export.headers["content-disposition"]
        assert "<style>" in export.text
        assert 'href="/static/' not in export.text and 'src="/static/' not in export.text
        assert c.get(f"/scans/{sid}/report.json").json()["counts"]["critical"] >= 1


def test_percent_never_rounds_to_certainty():
    from bob.web.app import _pct
    assert _pct(0.99999) == ">99.9%" and _pct(0.00001) == "<0.1%" and _pct(0.58123) == "58.1%"


def test_referrer_policy_lets_browsers_send_our_origin(client):
    # With no-referrer, browsers send "Origin: null" on form posts and every form was refused.
    r = client.get("/")
    assert r.headers["referrer-policy"] == "same-origin"
