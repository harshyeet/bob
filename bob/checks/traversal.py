"""Path traversal / local file inclusion, proven by reading a world-readable
system file (/etc/passwd or win.ini) that holds no secrets."""
from __future__ import annotations

import re

from . import Context, check, evidence
from .inject import send, targets
from ..models import Confidence, Finding, Severity

FILE_PARAM = re.compile(r"file|path|page|doc|template|include|inc|dir|folder|download|view|lang|"
                        r"load|read|name|src|img|image|attachment", re.I)
PAYLOADS = [
    "../../../../../../../../etc/passwd",
    "....//....//....//....//....//....//etc/passwd",
    "/etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
]
PROOF = re.compile(r"root:[x*!]?:0:0:|\[fonts\]|; for 16-bit app support")


@check("traversal", "Path traversal", "A01", active=True)
async def run(ctx: Context) -> list[Finding]:
    out = []
    for point, param in targets(ctx):
        value = point.params.get(param, "")
        if not (FILE_PARAM.search(param) or "/" in value or re.search(r"\.\w{2,4}$", value)):
            continue
        for payload in PAYLOADS:
            try:
                ex = await send(ctx, point, param, payload)
            except Exception:
                break
            m = PROOF.search(ex.response_body)
            if not m:
                continue
            out.append(Finding(
                "traversal", "Path traversal (arbitrary file read)", Severity.HIGH, "A01", point.url,
                f"The `{param}` parameter is used as a file path without being restricted, so `{payload}` "
                "read a system file. An attacker can read source code, config files and secrets.",
                "Map user input to an allow-list of files (e.g. by ID), or resolve the path and check it "
                "stays inside the intended folder before opening it.",
                Confidence.CONFIRMED, "CWE-22", parameter=param,
                evidence=[evidence("System file contents returned", ex, m.group(0))],
                affected=[point.page]))
            break
    return out
