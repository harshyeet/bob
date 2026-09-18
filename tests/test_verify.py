import pytest

from bob import verify
from bob.verify import VerificationError


def fake_dns(records: dict[str, list[str]]):
    async def lookup(name):
        return records.get(name, [])
    return lookup


@pytest.mark.parametrize("raw,expected", [
    ("Example.COM", "example.com"),
    ("https://example.com/path?q=1", "example.com"),
    ("example.com.", "example.com"),
    ("example.com:8443", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("localhost", "localhost"),
    ("127.0.0.1", "127.0.0.1"),
    ("[::1]:8080", "::1"),
])
def test_normalize(raw, expected):
    assert verify.normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "com", "user:pw@example.com", "-bad.com", "exa mple.com"])
def test_normalize_rejects(raw):
    with pytest.raises(VerificationError):
        verify.normalize_domain(raw)


def test_tokens_are_random():
    assert verify.new_token() != verify.new_token()
    assert len(verify.new_token()) == 32


def test_instructions():
    ins = verify.instructions("example.com", "abc")
    assert ins.record_name == "_bob-verify.example.com"
    assert ins.value == "bob-verify=abc"


async def test_check_matches_exact_token():
    dns = fake_dns({"_bob-verify.example.com": ["other=1", "bob-verify=abc"]})
    assert await verify.check("example.com", "abc", dns)
    assert not await verify.check("example.com", "abd", dns)
    assert not await verify.check("other.com", "abc", dns)


async def test_someone_elses_record_does_not_unlock_my_token():
    dns = fake_dns({"_bob-verify.example.com": ["bob-verify=theirs"]})
    assert not await verify.check("example.com", "mine", dns)


def test_covering_domain_subdomains():
    domains = [{"name": "example.com", "token": "t", "verified_at": 1, "include_subdomains": 0},
               {"name": "corp.net", "token": "t", "verified_at": 1, "include_subdomains": 1},
               {"name": "pending.org", "token": "t", "verified_at": None, "include_subdomains": 1}]
    assert verify.covering_domain("example.com", domains)["name"] == "example.com"
    assert verify.covering_domain("www.example.com", domains) is None
    assert verify.covering_domain("api.corp.net", domains)["name"] == "corp.net"
    assert verify.covering_domain("evilcorp.net", domains) is None
    assert verify.covering_domain("pending.org", domains) is None


async def test_authorize_rechecks_record():
    domains = [{"name": "example.com", "token": "t", "verified_at": 1, "include_subdomains": 0}]
    assert await verify.authorize("example.com", domains, fake_dns({"_bob-verify.example.com": ["bob-verify=t"]}))
    with pytest.raises(VerificationError, match="missing or changed"):
        await verify.authorize("example.com", domains, fake_dns({}))


async def test_authorize_rejects_ips_and_allows_local():
    with pytest.raises(VerificationError, match="raw IP"):
        await verify.authorize("93.184.216.34", [], fake_dns({}))
    assert await verify.authorize("127.0.0.1", [], fake_dns({})) is None
