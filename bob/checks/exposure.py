"""Files that should never be public: VCS metadata, secrets, backups, debug pages.

A 200 response is not enough. Many sites answer 200 for every path, so each
file must also match a pattern only the real file would contain.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from . import Context, check, evidence
from ..models import Confidence, Finding, Severity


@dataclass
class Probe:
    path: str
    pattern: str
    title: str
    severity: Severity
    why: str
    cwe: str = "CWE-538"


PROBES = [
    Probe("/.git/HEAD", r"^(ref: refs/|[0-9a-f]{40}\s*$)", "Git repository exposed", Severity.HIGH,
          "The .git folder is downloadable, so the site's full source code and history (often including "
          "old passwords and keys) can be rebuilt with tools like git-dumper.", "CWE-527"),
    Probe("/.git/config", r"^\[core\]", "Git repository exposed", Severity.HIGH,
          "The .git folder is downloadable, so the site's source code can be rebuilt.", "CWE-527"),
    Probe("/.svn/entries", r"^(\d+\s*$|<\?xml)", "Subversion metadata exposed", Severity.HIGH,
          "Subversion metadata is downloadable, which can reveal source code.", "CWE-527"),
    Probe("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=.*\n[A-Z][A-Z0-9_]{2,}\s*=", "Environment file (.env) exposed",
          Severity.CRITICAL, "The .env file usually holds database passwords, API keys and signing secrets."),
    Probe("/.aws/credentials", r"aws_access_key_id", "AWS credentials file exposed", Severity.CRITICAL,
          "AWS access keys are downloadable."),
    Probe("/id_rsa", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "SSH private key exposed", Severity.CRITICAL,
          "A private key is downloadable."),
    Probe("/.htpasswd", r"(?m)^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[\w./]{13}$)", "htpasswd file exposed",
          Severity.HIGH, "Password hashes for HTTP basic authentication are downloadable."),
    Probe("/wp-config.php.bak", r"DB_PASSWORD|DB_USER", "Configuration backup exposed", Severity.CRITICAL,
          "A backup of the WordPress config is served as plain text, including the database password."),
    Probe("/wp-config.php~", r"DB_PASSWORD|DB_USER", "Configuration backup exposed", Severity.CRITICAL,
          "An editor backup of the WordPress config is served as plain text."),
    Probe("/config.php.bak", r"<\?php", "Configuration backup exposed", Severity.HIGH,
          "A PHP config backup is served as source code instead of being executed."),
    Probe("/backup.sql", r"CREATE TABLE|INSERT INTO", "Database dump exposed", Severity.CRITICAL,
          "A database dump is downloadable."),
    Probe("/dump.sql", r"CREATE TABLE|INSERT INTO", "Database dump exposed", Severity.CRITICAL,
          "A database dump is downloadable."),
    Probe("/.DS_Store", r"Bud1", "macOS .DS_Store file exposed", Severity.LOW,
          "The .DS_Store file lists the names of files in the folder, including hidden ones."),
    Probe("/phpinfo.php", r"phpinfo\(\)|<title>PHP \d", "phpinfo() page exposed", Severity.MEDIUM,
          "phpinfo() shows the server's full configuration, paths, modules and environment variables.",
          "CWE-200"),
    Probe("/info.php", r"phpinfo\(\)|<title>PHP \d", "phpinfo() page exposed", Severity.MEDIUM,
          "phpinfo() shows the server's full configuration.", "CWE-200"),
    Probe("/server-status", r"Apache Server Status", "Apache server-status exposed", Severity.MEDIUM,
          "server-status shows live requests, client IPs and internal URLs.", "CWE-200"),
    Probe("/web.config", r"<configuration", "web.config exposed", Severity.HIGH,
          "The IIS configuration file is downloadable and may hold connection strings."),
    Probe("/docker-compose.yml", r"(?m)^services:", "docker-compose.yml exposed", Severity.MEDIUM,
          "The Docker Compose file reveals the site's infrastructure and sometimes passwords."),
    Probe("/actuator/env", r"propertySources|activeProfiles", "Spring Boot actuator /env exposed", Severity.HIGH,
          "The actuator env endpoint lists configuration properties, which can include secrets.", "CWE-200"),
    Probe("/elmah.axd", r"Error Log for", "ELMAH error log exposed", Severity.HIGH,
          "The ELMAH error log shows full error details, often including session cookies.", "CWE-200"),
]

SECRET_VALUE = re.compile(r"(?m)^([A-Z][A-Z0-9_]*(?:PASS|SECRET|KEY|TOKEN)[A-Z0-9_]*\s*=\s*)(.+)$")


def redact(text: str) -> str:
    """Keep the evidence useful without copying live secrets into the report."""
    return SECRET_VALUE.sub(lambda m: m.group(1) + (m.group(2)[:3] + "…[redacted]"), text)


def _similar(a: str, b: str) -> bool:
    return a.strip() == b.strip() or (len(a) > 200 and a[:200] == b[:200])


@check("exposure", "Sensitive files", "A05")
async def run(ctx: Context) -> list[Finding]:
    missing = await ctx.not_found()
    missing_body = missing.response_body if missing else ""

    async def probe(p: Probe):
        try:
            ex = await ctx.client.get(ctx.scope.url(p.path))
        except Exception:
            return None
        if ex.status != 200 or not ex.response_body:
            return None
        if missing and missing.status == 200 and _similar(ex.response_body, missing_body):
            return None
        body = ex.response_body[:20000]
        if not re.search(p.pattern, body, re.M):
            return None
        return p, ex

    results = await asyncio.gather(*(probe(p) for p in PROBES))
    out: dict[str, Finding] = {}
    for r in results:
        if not r:
            continue
        p, ex = r
        ev = evidence(f"{p.path} returned the real file", ex)
        ev.response = redact(ev.response)
        if p.title in out:                      # e.g. both .git/HEAD and .git/config
            out[p.title].affected.append(ex.url)
            out[p.title].evidence.append(ev)
            continue
        out[p.title] = Finding(
            "exposure", p.title, p.severity, "A05", ex.url,
            f"{ex.url} is publicly readable. {p.why}",
            "Remove the file from the web root, or block the path in the web server "
            "(e.g. `location ~ /\\. { deny all; }` in nginx), then rotate any secret it contained.",
            Confidence.CONFIRMED, p.cwe, evidence=[ev], affected=[ex.url])
    return list(out.values())
