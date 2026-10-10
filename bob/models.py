"""Plain data types shared by the scanner, checks and web UI."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["critical", "high", "medium", "low", "info"].index(self.value)


class Confidence(str, Enum):
    CONFIRMED = "confirmed"   # re-tested and reproduced
    FIRM = "firm"             # strong single observation
    TENTATIVE = "tentative"   # worth a manual look


OWASP = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}


@dataclass
class Exchange:
    """One HTTP request and its response, trimmed for use as evidence."""
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    status: int
    response_headers: dict[str, str]
    response_body: str
    elapsed: float

    def excerpt(self, needle: str | None = None, width: int = 240) -> str:
        body = self.response_body
        if needle and needle in body:
            i = body.index(needle)
            start = max(0, i - width // 2)
            return ("…" if start else "") + body[start:start + width] + "…"
        return body[:width] + ("…" if len(body) > width else "")


@dataclass
class Evidence:
    summary: str
    request: str = ""
    response: str = ""


@dataclass
class Finding:
    check: str
    title: str
    severity: Severity
    owasp: str
    url: str
    description: str
    remediation: str
    confidence: Confidence = Confidence.FIRM
    cwe: str | None = None
    parameter: str | None = None
    evidence: list[Evidence] = field(default_factory=list)
    cves: list[dict] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    affected: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """Identity used to group duplicates and compare scans."""
        return f"{self.check}|{self.parameter or ''}|{self.title}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["owasp_name"] = OWASP.get(self.owasp, "")
        d["key"] = self.key
        return d


@dataclass
class Software:
    name: str
    version: str | None
    confidence: Confidence
    evidence: list[str] = field(default_factory=list)
    ecosystem: str | None = None      # "npm" for OSV lookups
    package: str | None = None        # package name in that ecosystem
    cpe: str | None = None            # NVD CPE vendor:product
    notes: list[str] = field(default_factory=list)
    vulns: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["confidence"] = self.confidence.value
        return d
