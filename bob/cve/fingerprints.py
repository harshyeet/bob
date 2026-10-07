"""Exact library versions from file contents.

bob ships hashes of the official builds of popular JavaScript libraries
(built by tools/build_fingerprints.py). Before hashing, license banners,
source-map comments and whitespace are removed, so a file still matches after
someone strips its version banner or renames it.
"""
from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from importlib import resources

BANNER = re.compile(r"/\*[!*][\s\S]*?\*/")
MAP_COMMENT = re.compile(r"//[#@] sourceMappingURL=\S*")
SPACE = re.compile(r"\s+")


def normalize(js: str) -> str:
    js = BANNER.sub("", js)
    js = MAP_COMMENT.sub("", js)
    return SPACE.sub("", js)


def digest(js: str) -> str:
    return hashlib.sha256(normalize(js).encode("utf-8", "replace")).hexdigest()


@lru_cache(maxsize=1)
def table() -> dict[str, list]:
    try:
        text = resources.files("bob.data").joinpath("fingerprints.json").read_text()
    except (FileNotFoundError, ModuleNotFoundError):
        return {}
    return json.loads(text)["hashes"]


def lookup(js: str) -> tuple[str, list[str]] | None:
    """(package, versions) if this file is an unmodified official build."""
    if len(js) < 500:
        return None
    hit = table().get(digest(js))
    if not hit:
        return None
    return hit[0], hit[1]
