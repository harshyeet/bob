# bob

A web vulnerability scanner for websites you own. bob runs on your computer, checks a site for
common OWASP Top 10 problems and outdated software with known CVEs, and writes the results up as
a readable report in your browser.

bob will only scan a domain after its owner has added a DNS TXT record for it.

## Quick start

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e .
bob
```

This opens `http://127.0.0.1:8080/`. Then:

1. **Domains → Add domain.** bob gives you a TXT record like this one:

   | Name | Type | Value |
   |---|---|---|
   | `_bob-verify.example.com` | TXT | `bob-verify=0a57a6071746a9a9adb151f85f68037a` |

2. Add it at your DNS provider and click **Check now**.
3. **New scan.** Pick *Quick* (looks only) or *Full* (also sends harmless test inputs).
4. Watch the scan run live, then read the report. **Download report** saves a single HTML file
   that works offline. **Save as PDF** uses the browser's print dialog, with a print layout.

Sites on `localhost` / `127.0.0.1` can be scanned without verifying, for testing your own apps.

Options: `bob --port 9000`, `bob --no-browser`. Data lives in `~/.local/share/bob`
(set `BOB_DATA_DIR` to change it). Set `NVD_API_KEY` for faster NVD lookups.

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

The tests run bob against `lab/app.py`, a small intentionally vulnerable site with a fixed twin.
A full scan must find every planted bug in the vulnerable version and nothing above *info* in the
fixed one. `tools/build_fingerprints.py` rebuilds the JavaScript library hash table.

An automated scan finds common, detectable problems. It can't find logic flaws, broken
authorization between users, or anything behind a login.

## License

MIT
