import pytest

from bob.cve.cvss import base_score, severity


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_known_scores(vector, score):
    assert base_score(vector) == score


def test_bad_vectors():
    assert base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") is None      # CVSS v2
    assert base_score("CVSS:3.1/AV:X") is None


def test_severity_bands():
    assert [severity(s) for s in (9.8, 7.0, 4.0, 0.1, 0.0, None)] == \
        ["critical", "high", "medium", "low", "none", "unknown"]
