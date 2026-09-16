"""Domain ownership verification with a DNS TXT record.

To scan a domain, its owner adds

    _bob-verify.example.com.  TXT  "bob-verify=<token>"

where <token> is random and stored locally. Because the token is random rather
than derived from the domain, a record someone else added for their own copy of
bob does not unlock yours. The record is checked again before every scan, so
removing it revokes access.
"""
from __future__ import annotations

import ipaddress
import secrets
from dataclasses import dataclass
from typing import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.resolver

from .config import settings

RECORD_PREFIX = "_bob-verify"
VALUE_PREFIX = "bob-verify="

TxtLookup = Callable[[str], Awaitable[list[str]]]


class VerificationError(Exception):
    pass


def normalize_domain(value: str) -> str:
    """Lowercase, strip scheme/path/port/trailing dot, and IDNA-encode."""
    v = value.strip().lower()
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in v:
        raise VerificationError("credentials are not allowed in a domain")
    if v.startswith("["):                     # [::1]:8080
        v = v[1:v.index("]")] if "]" in v else v
    elif v.count(":") == 1:
        v = v.split(":", 1)[0]
    v = v.rstrip(".")
    if not v:
        raise VerificationError("empty domain")
    if is_ip(v):
        return v
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise VerificationError(f"invalid domain: {e}") from None
    labels = v.split(".")
    if len(labels) < 2 and v not in settings.local_hosts:
        raise VerificationError("enter a full domain such as example.com")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-") \
                or not all(c.isalnum() or c in "-_" for c in label):
            raise VerificationError(f"invalid domain label: {label!r}")
    return v


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_local(host: str) -> bool:
    """Local test hosts skip DNS verification. Nothing else does."""
    return host in settings.local_hosts


def new_token() -> str:
    return secrets.token_hex(16)


@dataclass
class Instructions:
    record_name: str
    record_type: str
    value: str


def instructions(domain: str, token: str) -> Instructions:
    return Instructions(f"{RECORD_PREFIX}.{domain}", "TXT", f"{VALUE_PREFIX}{token}")


async def dns_txt(name: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 8.0
    try:
        answer = await resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:
        raise VerificationError(f"DNS lookup for {name} failed: {e.__class__.__name__}") from None
    out = []
    for rdata in answer:
        # Long TXT values are split into several strings; join them.
        out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
    return out


async def check(domain: str, token: str, lookup: TxtLookup = dns_txt) -> bool:
    expected = VALUE_PREFIX + token
    values = await lookup(f"{RECORD_PREFIX}.{domain}")
    return any(secrets.compare_digest(v.strip().strip('"'), expected) for v in values)


def covering_domain(host: str, domains: list[dict]) -> dict | None:
    """The verified domain entry that authorizes scanning `host`, if any."""
    for d in domains:
        if not d.get("verified_at"):
            continue
        name = d["name"]
        if host == name or (d.get("include_subdomains") and host.endswith("." + name)):
            return d
    return None


async def authorize(host: str, domains: list[dict], lookup: TxtLookup = dns_txt) -> dict | None:
    """Re-check the TXT record for the entry covering `host`.

    Returns the entry if the record is still present, None for local hosts,
    and raises VerificationError otherwise.
    """
    if is_local(host):
        return None
    if is_ip(host):
        raise VerificationError("raw IP addresses cannot be verified; scan a domain name instead")
    entry = covering_domain(host, domains)
    if entry is None:
        raise VerificationError(f"{host} is not covered by a verified domain")
    if not await check(entry["name"], entry["token"], lookup):
        raise VerificationError(
            f"the TXT record for {entry['name']} is missing or changed; verify the domain again")
    return entry
