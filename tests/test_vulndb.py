import json
from pathlib import Path

import httpx

from bob.checks.components import upgrade_target, vkey
from bob.cve.vulndb import VulnDB, parse_osv
from bob.db import Database
from tests.helpers import run_check

OSV = json.loads((Path(__file__).parent / "fixtures" / "osv-jquery-1.12.4.json").read_text())
# Test values. CVE-2020-11023 really is in CISA's KEV catalog; the EPSS numbers are made up.
KEV = {"vulnerabilities": [{"cveID": "CVE-2020-11023"}]}
EPSS = {"data": [{"cve": "CVE-2019-11358", "epss": "0.30", "percentile": "0.9"},
                 {"cve": "CVE-2020-11022", "epss": "0.90", "percentile": "0.99"}]}


def mock_client(calls):
    def handler(request: httpx.Request):
        calls.append(request.url.host)
        if request.url.host == "api.osv.dev":
            return httpx.Response(200, json=OSV)
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json=KEV)
        if request.url.host == "api.first.org":
            return httpx.Response(200, json=EPSS)
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(404)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_parse_osv_real_advisory():
    v = parse_osv(OSV["vulns"][0], "jquery")
    assert v.id == "CVE-2019-11358"
    assert v.fixed == ["3.4.0"]               # other packages' fixes are ignored
    assert v.score == 6.1 and v.severity == "medium"


def test_upgrade_target():
    vulns = [parse_osv(x, "jquery") for x in OSV["vulns"]]
    assert upgrade_target("1.12.4", vulns) == "3.5.0"
    assert vkey("3.10.0") > vkey("3.9.1")


async def test_lookup_ranks_kev_first_and_caches():
    calls = []
    db = Database(":memory:")
    vdb = VulnDB(db, mock_client(calls), nvd_delay=0)
    from bob.models import Confidence, Software
    sw = Software("jQuery", "1.12.4", Confidence.CONFIRMED, ecosystem="npm", package="jquery")
    vulns = await vdb.for_software(sw)
    await vdb.enrich(vulns, [])
    vulns.sort(key=lambda v: v.priority)
    assert vulns[0].id == "CVE-2020-11023" and vulns[0].kev
    assert vulns[1].id == "CVE-2020-11022"    # highest EPSS among the rest
    await vdb.for_software(sw)
    assert calls.count("api.osv.dev") == 1    # second lookup served from cache


async def test_components_check_end_to_end(vuln_lab):
    vdb = VulnDB(Database(":memory:"), mock_client([]), nvd_delay=0)
    from bob.checks import REGISTRY, Context, load_all
    from bob.crawler import Crawler
    from bob.http import Client
    from bob.scope import Scope
    load_all()
    scope = Scope.for_target(vuln_lab)
    await scope.pin()
    async with Client(scope, rps=500) as c:
        site = await Crawler(c).crawl()
        ctx = Context(c, site, vulndb=vdb)
        findings = await REGISTRY["components"].fn(ctx)
    names = {s.name: s.version for s in ctx.software}
    assert names["jQuery"] == "1.12.4" and names["nginx"] == "1.18.0" and names["PHP"] == "7.4.3"
    jq = next(f for f in findings if f.parameter == "jQuery")
    assert jq.severity.value == "high"        # raised because a CVE is exploited in the wild
    assert "Upgrade jQuery to 3.5.0" in jq.remediation
    assert jq.confidence.value == "confirmed"  # identified by file fingerprint


async def test_components_offline(safe_lab):
    assert await run_check("components", safe_lab) == []
