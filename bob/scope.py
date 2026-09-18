"""What a scan may touch: one verified host, pinned to the IPs it resolved to."""
from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit


class ScopeError(Exception):
    pass


def normalize_url(url: str, base: str | None = None) -> str | None:
    """Absolute, fragment-free URL with a lowercase host, or None if not http(s)."""
    if base:
        url = urljoin(base, url)
    url, _ = urldefrag(url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    netloc = parts.hostname.lower()
    if ":" in netloc:
        netloc = f"[{netloc}]"
    default = {"http": 80, "https": 443}[parts.scheme]
    try:
        port = parts.port
    except ValueError:
        return None
    if port and port != default:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


@dataclass
class Scope:
    origin: str                                  # e.g. https://example.com
    hosts: set[str] = field(default_factory=set)
    pins: dict[str, str] = field(default_factory=dict)

    @classmethod
    def for_target(cls, target: str) -> "Scope":
        url = normalize_url(target if "://" in target else "https://" + target)
        if not url:
            raise ScopeError(f"not an http(s) URL: {target}")
        parts = urlsplit(url)
        return cls(origin=f"{parts.scheme}://{parts.netloc}", hosts={parts.hostname})

    @property
    def host(self) -> str:
        return urlsplit(self.origin).hostname

    @property
    def scheme(self) -> str:
        return urlsplit(self.origin).scheme

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and parts.hostname in self.hosts

    def url(self, path: str) -> str:
        return urljoin(self.origin + "/", path.lstrip("/"))

    async def pin(self) -> None:
        """Resolve every in-scope host once and keep using those addresses.

        Without this, DNS could answer differently halfway through a scan
        (DNS rebinding) and send requests to a server that was never verified.
        """
        loop = asyncio.get_running_loop()
        for host in self.hosts:
            try:
                infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            except socket.gaierror as e:
                raise ScopeError(f"could not resolve {host}: {e}") from None
            if not infos:
                raise ScopeError(f"could not resolve {host}")
            # Prefer IPv4: it works on more networks.
            infos.sort(key=lambda i: i[0] != socket.AF_INET)
            self.pins[host] = infos[0][4][0]
