from bob.config import Settings
from bob.db import Database
from bob.scanner import Scanner


async def no_dns(name):
    return []


async def scan(url, mode, **options):
    db = Database(":memory:")
    scanner = Scanner(db, Settings(max_requests_per_second=1000), vulndb_factory=lambda: None, txt_lookup=no_dns)
    sid = db.create_scan(url, mode, {"rps": 1000, "cmdi_delay": 1, **options})
    await scanner.run(sid)
    return db, sid


async def test_full_scan_of_vulnerable_lab(vuln_lab):
    db, sid = await scan(vuln_lab, "full")
    s = db.scan(sid)
    assert s["status"] == "done", s["error"]
    checks = {f["check"] for f in db.findings(sid)}
    assert {"xss", "sqli", "ssti", "cmdi", "traversal", "redirect", "exposure", "headers", "cors"} <= checks
    assert s["stats"]["grade"] == "F"
    kinds = {e["kind"] for e in db.events(sid)}
    assert {"stage", "page", "check", "finding", "done"} <= kinds
    assert any(sw["name"] == "jQuery" for sw in db.software(sid))


async def test_full_scan_of_fixed_lab_is_clean(safe_lab):
    db, sid = await scan(safe_lab, "full")
    assert db.scan(sid)["status"] == "done"
    # Only "check by hand" notes are allowed: /ping takes a host name (SSRF candidate).
    assert [f["title"] for f in db.findings(sid) if f["severity"] != "info"] == []
    assert db.scan(sid)["stats"]["grade"] == "A"


async def test_quick_scan_sends_no_test_inputs(vuln_lab):
    db, sid = await scan(vuln_lab, "quick")
    checks = {f["check"] for f in db.findings(sid)}
    assert not checks & {"xss", "sqli", "ssti", "cmdi", "traversal", "redirect"}


async def test_unverified_domain_is_refused():
    db, sid = await scan("https://example.com", "quick")
    s = db.scan(sid)
    assert s["status"] == "failed"
    assert "not covered by a verified domain" in s["error"]



async def test_unreachable_site_fails_instead_of_scoring_an_a(vuln_lab):
    # The lab speaks plain HTTP. Over https nothing loads, which once came back as a clean "A".
    db, sid = await scan(vuln_lab.replace("http://", "https://"), "quick")
    s = db.scan(sid)
    assert s["status"] == "failed"
    assert "nothing to test" in s["error"] and "http://" in s["error"]
    assert db.findings(sid) == []
