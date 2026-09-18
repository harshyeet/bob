import pytest

from bob.scope import Scope, ScopeError, normalize_url


@pytest.mark.parametrize("raw,base,expected", [
    ("HTTP://Example.com", None, "http://example.com/"),
    ("https://example.com:443/a#frag", None, "https://example.com/a"),
    ("http://example.com:8080/x?y=1", None, "http://example.com:8080/x?y=1"),
    ("../b", "https://example.com/a/c", "https://example.com/b"),
    ("javascript:alert(1)", "https://example.com/", None),
    ("mailto:a@b.c", None, None),
    ("http://example.com:99999/", None, None),
])
def test_normalize_url(raw, base, expected):
    assert normalize_url(raw, base) == expected


def test_scope_allows_only_target_host():
    s = Scope.for_target("example.com")
    assert s.origin == "https://example.com"
    assert s.allows("https://example.com/login")
    assert s.allows("http://example.com/")
    assert not s.allows("https://evil.com/")
    assert not s.allows("https://sub.example.com/")
    assert not s.allows("https://example.com.evil.com/")


def test_scope_url():
    s = Scope.for_target("http://127.0.0.1:8000")
    assert s.url("/robots.txt") == "http://127.0.0.1:8000/robots.txt"


def test_bad_target():
    with pytest.raises(ScopeError):
        Scope.for_target("ftp://example.com")


async def test_pin_localhost():
    s = Scope.for_target("http://localhost:1234")
    await s.pin()
    assert s.pins["localhost"] in ("127.0.0.1", "::1")
