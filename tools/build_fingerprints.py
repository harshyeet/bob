"""Build bob/data/fingerprints.json from official npm releases.

Downloads one or two dist files per version through the jsDelivr CDN and
records the normalized hash of each. Run it again to pick up new releases:

    python tools/build_fingerprints.py
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import re
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bob.cve.fingerprints import digest  # noqa: E402

FILES = {
    "jquery": ["dist/jquery.min.js", "dist/jquery.js"],
    "jquery-ui": ["dist/jquery-ui.min.js"],
    "bootstrap": ["dist/js/bootstrap.min.js", "dist/js/bootstrap.bundle.min.js"],
    "angular": ["angular.min.js"],
    "lodash": ["lodash.min.js", "lodash.js"],
    "underscore": ["underscore-min.js"],
    "moment": ["min/moment.min.js"],
    "vue": ["dist/vue.min.js", "dist/vue.global.prod.js"],
    "handlebars": ["dist/handlebars.min.js"],
    "dompurify": ["dist/purify.min.js"],
}
STABLE = re.compile(r"^\d+\.\d+\.\d+$")
OUT = Path(__file__).resolve().parents[1] / "bob" / "data" / "fingerprints.json"


async def versions(client: httpx.AsyncClient, pkg: str) -> list[str]:
    r = await client.get(f"https://data.jsdelivr.com/v1/package/npm/{pkg}")
    r.raise_for_status()
    return [v for v in r.json()["versions"] if STABLE.match(v)]


async def main() -> None:
    hashes: dict[str, list] = {}
    sem = asyncio.Semaphore(12)
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": "bob-fingerprint-builder"}) as client:
        async def fetch(pkg: str, ver: str, path: str):
            async with sem:
                try:
                    r = await client.get(f"https://cdn.jsdelivr.net/npm/{pkg}@{ver}/{path}")
                except httpx.HTTPError:
                    return
            if r.status_code == 200 and len(r.text) > 500:
                entry = hashes.setdefault(digest(r.text), [pkg, []])
                if entry[0] == pkg and ver not in entry[1]:
                    entry[1].append(ver)

        jobs = []
        for pkg, paths in FILES.items():
            vers = await versions(client, pkg)
            print(f"{pkg}: {len(vers)} versions", file=sys.stderr)
            jobs += [fetch(pkg, v, p) for v in vers for p in paths]
        await asyncio.gather(*jobs)
    for entry in hashes.values():
        entry[1].sort(key=lambda v: tuple(int(x) for x in v.split(".")))
    OUT.write_text(json.dumps({"built": dt.date.today().isoformat(), "packages": sorted(FILES),
                               "hashes": dict(sorted(hashes.items()))}, separators=(",", ":")))
    print(f"{len(hashes)} fingerprints -> {OUT}", file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main())
