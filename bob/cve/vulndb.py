"""Known vulnerabilities for detected software, ranked by real-world risk.

- OSV (osv.dev) for npm packages: it evaluates version ranges itself.
- NVD for server software, matched by CPE name.
- CISA KEV: CVEs known to be exploited in the wild.
- EPSS (FIRST): the estimated probability a CVE is exploited in the next 30 days.

Only product names and versions are sent to these services, never the target's
address. Results are cached for a day.
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import asdict, dataclass, field

import httpx

from ..db import Database
from ..models import Software
from .cvss import base_score, severity

OSV_URL = "https://api.osv.dev/v1/query"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
DAY = 24 * 3600
GHSA_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}


class LookupError_(Exception):
    pass


@dataclass
class Vuln:
    id: str                          # CVE ID when there is one
    summary: str
    score: float | None
    severity: str
    url: str
    aliases: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    epss_percentile: float | None = None

    @property
    def priority(self) -> tuple:
        """Sort key: exploited in the wild first, then likely to be, then severity."""
        return (not self.kev, -(self.epss or 0), -(self.score or 0))

    def to_dict(self) -> dict:
        return asdict(self)


def _cve_of(ids: list[str]) -> str | None:
    return next((i for i in ids if i.startswith("CVE-")), None)


def parse_osv(vuln: dict, package: str | None = None) -> Vuln:
    ids = [vuln["id"], *vuln.get("aliases", [])]
    cve = _cve_of(ids) or vuln["id"]
    score = None
    for sev in vuln.get("severity", []):
        if sev.get("type", "").startswith("CVSS_V3"):
            score = base_score(sev.get("score", ""))
    label = severity(score) if score is not None else \
        GHSA_SEVERITY.get(vuln.get("database_specific", {}).get("severity", ""), "unknown")
    # An advisory can cover several packages; only this package's fixes count.
    affected = [a for a in vuln.get("affected", [])
                if package is None or (a.get("package", {}).get("name") == package
                                       and a.get("package", {}).get("ecosystem") == "npm")]
    fixed = sorted({e["fixed"] for a in affected for r in a.get("ranges", [])
                    for e in r.get("events", []) if "fixed" in e})
    summary = vuln.get("summary") or (vuln.get("details") or "")[:200]
    url = f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.startswith("CVE-") else f"https://osv.dev/vulnerability/{vuln['id']}"
    return Vuln(cve, summary, score, label, url, [i for i in ids if i != cve], fixed)


def parse_nvd(item: dict) -> Vuln:
    cve = item["cve"]
    metrics = cve.get("metrics", {})
    score, label = None, "unknown"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            score = data.get("baseScore")
            label = (data.get("baseSeverity") or metrics[key][0].get("baseSeverity") or severity(score)).lower()
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return Vuln(cve["id"], desc[:300], score, label, f"https://nvd.nist.gov/vuln/detail/{cve['id']}")


class VulnDB:
    def __init__(self, cache: Database | None = None, client: httpx.AsyncClient | None = None,
                 nvd_key: str | None = None, nvd_delay: float | None = None):
        self.cache = cache
        self.client = client or httpx.AsyncClient(timeout=30, headers={"User-Agent": "bob-scanner"})
        self.nvd_key = nvd_key or os.environ.get("NVD_API_KEY")
        self._nvd_lock = asyncio.Lock()
        # NVD allows 5 requests per 30 seconds without an API key, 50 with one.
        self.nvd_delay = nvd_delay if nvd_delay is not None else (0.6 if self.nvd_key else 6.0)

    async def close(self) -> None:
        await self.client.aclose()

    def _cached(self, key: str, max_age: float = DAY):
        return self.cache.cache_get(key, max_age) if self.cache else None

    def _store(self, key: str, value) -> None:
        if self.cache:
            self.cache.cache_put(key, value)

    async def osv(self, package: str, version: str) -> list[Vuln]:
        key = f"osv:{package}@{version}"
        data = self._cached(key)
        if data is None:
            r = await self.client.post(OSV_URL, json={"package": {"name": package, "ecosystem": "npm"},
                                                      "version": version})
            if r.status_code != 200:
                raise LookupError_(f"OSV returned HTTP {r.status_code}")
            data = r.json().get("vulns", [])
            self._store(key, data)
        return [parse_osv(v, package) for v in data]

    async def nvd(self, cpe: str, version: str) -> list[Vuln]:
        key = f"nvd:{cpe}:{version}"
        data = self._cached(key)
        if data is None:
            name = f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*"
            headers = {"apiKey": self.nvd_key} if self.nvd_key else {}
            async with self._nvd_lock:   # NVD allows 5 requests per 30 s without a key
                r = await self.client.get(NVD_URL, params={"cpeName": name, "resultsPerPage": 200},
                                          headers=headers)
                if r.status_code == 404:  # not in the CPE dictionary: fall back to a match string
                    r = await self.client.get(NVD_URL, params={"virtualMatchString": name,
                                                               "resultsPerPage": 200}, headers=headers)
                await asyncio.sleep(self.nvd_delay)
            if r.status_code != 200:
                raise LookupError_(f"NVD returned HTTP {r.status_code}")
            data = r.json().get("vulnerabilities", [])
            self._store(key, data)
        return [parse_nvd(v) for v in data]

    async def kev(self) -> set[str]:
        data = self._cached("kev")
        if data is None:
            r = await self.client.get(KEV_URL)
            if r.status_code != 200:
                raise LookupError_(f"CISA KEV returned HTTP {r.status_code}")
            data = [v["cveID"] for v in r.json().get("vulnerabilities", [])]
            self._store("kev", data)
        return set(data)

    async def epss(self, cves: list[str]) -> dict[str, tuple[float, float]]:
        out: dict[str, tuple[float, float]] = {}
        todo = []
        for c in cves:
            hit = self._cached(f"epss:{c}")
            if hit is not None:
                out[c] = tuple(hit)
            else:
                todo.append(c)
        for i in range(0, len(todo), 100):
            batch = todo[i:i + 100]
            r = await self.client.get(EPSS_URL, params={"cve": ",".join(batch)})
            if r.status_code != 200:
                raise LookupError_(f"EPSS returned HTTP {r.status_code}")
            for row in r.json().get("data", []):
                val = (float(row["epss"]), float(row["percentile"]))
                out[row["cve"]] = val
                self._store(f"epss:{row['cve']}", list(val))
        return out

    async def for_software(self, sw: Software) -> list[Vuln]:
        if not sw.version:
            return []
        if sw.ecosystem == "npm" and sw.package:
            vulns = await self.osv(sw.package, sw.version)
        elif sw.cpe:
            vulns = await self.nvd(sw.cpe, sw.version)
        else:
            return []
        seen, unique = set(), []
        for v in vulns:
            if v.id not in seen:
                seen.add(v.id)
                unique.append(v)
        return unique

    async def enrich(self, vulns: list[Vuln], notes: list[str]) -> None:
        """Add KEV and EPSS data; failures become notes instead of errors."""
        cves = [v.id for v in vulns if v.id.startswith("CVE-")]
        try:
            kev = await self.kev()
            for v in vulns:
                v.kev = v.id in kev
        except (httpx.HTTPError, LookupError_) as e:
            notes.append(f"Couldn't load the CISA KEV list ({e.__class__.__name__}).")
        if cves:
            try:
                scores = await self.epss(cves)
                for v in vulns:
                    if v.id in scores:
                        v.epss, v.epss_percentile = scores[v.id]
            except (httpx.HTTPError, LookupError_) as e:
                notes.append(f"Couldn't load EPSS scores ({e.__class__.__name__}).")
