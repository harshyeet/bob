"""TLS certificate and protocol versions."""
from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
from urllib.parse import urlsplit

from . import Context, check
from ..models import Confidence, Evidence, Finding, Severity


def _connect(ip: str, port: int, sni: str, verify: bool, version: ssl.TLSVersion | None = None):
    ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")   # let old protocols negotiate at all
        except ssl.SSLError:
            pass
    with socket.create_connection((ip, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls:
            return tls.version(), tls.getpeercert(), tls.getpeercert(binary_form=True)


def cert_problems(cert: dict, now: dt.datetime | None = None) -> list[tuple[str, Severity, str]]:
    """Problems with a certificate dict as returned by getpeercert()."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    days = (not_after - now).days
    if days < 0:
        out.append(("TLS certificate has expired", Severity.HIGH,
                    f"The certificate expired on {not_after:%Y-%m-%d}. Browsers show a full-page warning."))
    elif days < 14:
        out.append(("TLS certificate expires soon", Severity.MEDIUM,
                    f"The certificate expires on {not_after:%Y-%m-%d}, in {days} days."))
    return out


@check("tls", "TLS configuration", "A02")
async def run(ctx: Context) -> list[Finding]:
    if ctx.scope.scheme != "https":
        return []
    parts = urlsplit(ctx.scope.origin)
    host, port = parts.hostname, parts.port or 443
    ip = ctx.scope.pins.get(host, host)
    out: list[Finding] = []
    url = ctx.scope.origin + "/"

    def finding(title, sev, desc, fix, cwe="CWE-295", ev=""):
        out.append(Finding("tls", title, sev, "A02", url, desc, fix, Confidence.CONFIRMED, cwe,
                           evidence=[Evidence(title, f"TLS handshake with {host}:{port} ({ip})", ev)] if ev else []))

    try:
        version, cert, _ = await asyncio.to_thread(_connect, ip, port, host, True)
        for title, sev, desc in cert_problems(cert):
            finding(title, sev, desc, "Renew the certificate and automate renewal (e.g. certbot).",
                    ev=f"notAfter: {cert['notAfter']}")
    except ssl.SSLCertVerificationError as e:
        finding("TLS certificate is not trusted", Severity.HIGH,
                f"Browsers will reject the certificate: {e.verify_message}. Visitors see a warning, and "
                "people who click through can be intercepted.",
                "Use a certificate from a public CA (Let's Encrypt is free) that matches the hostname "
                "and includes the full chain.", ev=str(e))
    except (OSError, ssl.SSLError):
        return out

    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            got, _, _ = await asyncio.to_thread(_connect, ip, port, host, False, ver)
        except (OSError, ssl.SSLError, ValueError):
            continue  # refused, or this machine's OpenSSL can't offer it
        if got in ("TLSv1", "TLSv1.1"):
            finding(f"Server accepts {name}", Severity.MEDIUM,
                    f"{name} is deprecated (RFC 8996) and has known weaknesses. Every current browser "
                    "supports TLS 1.2 or later.", "Allow only TLS 1.2 and TLS 1.3.", "CWE-327",
                    ev=f"negotiated {got}")
    return out
