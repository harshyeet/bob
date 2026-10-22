<p align="center">
  <img src="docs/banner.svg" alt="bob keeps watch over the websites you own" width="100%">
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white">
  <img alt="OWASP Top 10 2021" src="https://img.shields.io/badge/OWASP-Top%2010%202021-1b1f3d?style=flat-square">
  <img alt="CVE data from OSV, NVD, CISA KEV and EPSS" src="https://img.shields.io/badge/CVEs-OSV%20%C2%B7%20NVD%20%C2%B7%20KEV%20%C2%B7%20EPSS-c3433a?style=flat-square">
  <img alt="runs locally" src="https://img.shields.io/badge/runs-locally-2ea043?style=flat-square">
  <img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#a-look-around">A look around</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#cve-detection">CVE detection</a> ·
  <a href="#safety">Safety</a> ·
  <a href="#development">Development</a>
</p>

---

bob is a web vulnerability scanner for websites you own. It runs on your computer, crawls a
site, tests it against the OWASP Top 10, looks up the software it finds for known CVEs, and
writes it all up as a report you can actually read: what's wrong, the proof, and how to fix it,
with the most urgent problems first.

**bob only scans a domain after its owner adds a DNS TXT record for it**, and it checks the
record again before every scan. Nobody can point it at a site they don't control.

<p align="center"><img src="docs/screenshots/report.png" alt="A bob report in night and dawn themes: grade F, 5 critical, 9 high, 5 medium, 6 low and 3 info findings" width="100%"></p>

## Quick start

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e .
bob
```

This opens `http://127.0.0.1:8080/`. Then:

1. **Domains → Add domain.** bob gives you a TXT record to add at your DNS provider:

   <img src="docs/screenshots/domains.png" alt="The TXT record bob asks you to add, with copy buttons" width="100%">

2. Add it and click **Check now**. DNS changes can take a few minutes to show up.
3. **New scan.** Pick *Quick look* (reads only) or *Full scan* (also sends harmless test inputs).
4. Watch it run live, then read the report. **Download report** saves a single HTML file
   that works offline. **Save as PDF** uses the browser's print dialog, with a print layout.

Sites on `localhost` / `127.0.0.1` can be scanned without verifying, for testing your own apps.

Options: `bob --port 9000`, `bob --no-browser`. Data lives in `~/.local/share/bob`
(set `BOB_DATA_DIR` to change it). Set `NVD_API_KEY` for faster NVD lookups.

### Try it on the practice lab

The repo includes a small, deliberately vulnerable site, so you can see a full report without
touching anything real:

```sh
uvicorn --factory lab.app:create_app --port 9001 --no-server-header        # the vulnerable one
uvicorn --factory lab.app:create_fixed_app --port 9002 --no-server-header  # its fixed twin
```

Scan `http://127.0.0.1:9001` and you should get an F. Scan `http://127.0.0.1:9002` and you
should get an A.

## A look around

**Watch it work.** Findings appear as they're spotted, and the lighthouse speeds up while it scans.

<img src="docs/screenshots/live-scan.png" alt="A scan in progress: findings so far on the left, activity log on the right" width="100%">

**Proof for every finding.** Each one explains what's wrong, shows the request and response
that prove it, and says how to fix it. Outdated software comes with its CVEs, marked when
they're being exploited in the wild (KEV) and with their chance of exploitation (EPSS).

<img src="docs/screenshots/cve-finding.png" alt="An expanded finding: jQuery 1.12.4 with four CVEs, one marked KEV, EPSS percentages, evidence and the fix" width="100%">

**Every scan, at a glance.** The dashboard keeps your history, graded A to F. A scan that
can't reach the site says so instead of handing out a clean grade.

<img src="docs/screenshots/dashboard.png" alt="Recent scans on the dashboard: the fixed lab graded A, a failed scan, and the vulnerable lab graded F three times" width="100%">

**Works on your phone too**, in both themes. bob follows your system's dark mode, and the
sun/moon button switches it.

<p align="center"><img src="docs/screenshots/mobile.png" alt="A report on a phone in night and dawn themes" width="70%"></p>

## What it checks

| OWASP 2021 | Checks | Mode |
|---|---|---|
| A01 Broken Access Control | CORS with credentials, missing CSRF tokens, directory listing | passive |
| | Open redirect, path traversal | full |
| A02 Cryptographic Failures | Secrets in JavaScript, TLS certificate and protocol versions, HTTP/HTTPS use, mixed content | passive |
| A03 Injection | Reflected XSS, SQL injection (error and boolean), template injection, OS command injection (timing) | full |
| A04 Insecure Design | Can't be tested from outside; listed as manual in reports | – |
| A05 Security Misconfiguration | Security headers, cookie flags, exposed files (`.git`, `.env`, backups…), verbose errors | passive |
| A06 Vulnerable Components | Software versions → CVEs (see below) | passive |
| A07 Identification and Authentication Failures | Not covered yet | – |
| A08 Software and Data Integrity Failures | Third-party scripts without Subresource Integrity | passive |
| A09 Logging and Monitoring Failures | Can't be tested from outside; listed as manual in reports | – |
| A10 SSRF | Flags parameters that take URLs, for manual review. bob never sends SSRF payloads. | passive |

### CVE detection

bob identifies software from response headers, generator tags, version strings in URLs, and
version banners in JavaScript. For ten JavaScript libraries (Angular, Bootstrap, DOMPurify,
Handlebars, jQuery, jQuery UI, Lodash, Moment, Underscore, Vue) it also matches file contents
against hashes of every published build, so a minified file with its banner removed is still
identified.

Versions are looked up in:

- [OSV](https://osv.dev) for npm packages
- [NVD](https://nvd.nist.gov) for servers and platforms (nginx, Apache, PHP, WordPress…)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) to mark vulnerabilities exploited in the wild
- [FIRST EPSS](https://www.first.org/epss/) for the chance of exploitation

Known-exploited vulnerabilities are listed first, then by EPSS. Results are cached for a day.
Only product names, versions and CVE IDs are sent to these services, never the site you are
scanning. Tick *Skip online CVE lookups* to send nothing at all.

Limits worth knowing: Linux distributions often patch old versions without changing the version
number, so a `Server: nginx/1.18.0 (Ubuntu)` banner may be safer than its CVE list suggests.
NVD's version ranges are sometimes broader than the real fix, so check a CVE's details before
treating it as confirmed.

## Safety

- **Ownership.** Every scan re-checks the TXT record first, so removing it revokes access.
  bob is open source, so this stops casual misuse, not someone determined to edit the code.
  Only scan sites you own or have written permission to test.
- **Scope.** The target's IP address is resolved once and pinned for the whole scan, so DNS
  changes mid-scan can't point bob somewhere else. Redirects to other hosts are recorded, not followed.
- **Gentle by default.** 8 requests per second, 4 at a time, at most 3000 requests. The crawler
  skips links that look like they change data (log out, delete…), and POST forms are only submitted
  if you tick the option. Test inputs are harmless markers, arithmetic and read-only queries.
- **The UI.** bob listens on 127.0.0.1 only, rejects requests with any other `Host` header
  (blocking DNS rebinding), and requires a token on every form, so other websites can't start
  scans from your browser.
- **Evidence.** Secrets found during a scan are shown partly masked in reports.

## Development

```sh
pip install -e '.[dev]'
pytest
```

The tests run bob against [the practice lab](#try-it-on-the-practice-lab) (`lab/app.py`), a small intentionally vulnerable site with a fixed twin.
A full scan must find every planted bug in the vulnerable version and nothing above *info* in the
fixed one. `tools/build_fingerprints.py` rebuilds the JavaScript library hash table.

An automated scan finds common, detectable problems. It can't find logic flaws, broken
authorization between users, or anything behind a login.

## License

MIT
