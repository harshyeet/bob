from bob import report
from bob.models import Confidence, Finding, Severity


def f(title, sev, url="u", check="c"):
    return Finding(check, title, sev, "A05", url, "d", "r", Confidence.FIRM)


def test_merge_groups_by_key():
    out = report.merge([f("X", Severity.LOW, "a"), f("X", Severity.LOW, "b"), f("Y", Severity.HIGH)])
    assert [x.title for x in out] == ["Y", "X"]          # sorted by severity
    assert out[1].affected == ["a", "b"]


def test_grade():
    d = lambda sev: {"severity": sev}
    assert report.grade([]) == ("A", 100)
    assert report.grade([d("low")] * 3) == ("A", 94)
    assert report.grade([d("high")])[0] == "C"
    assert report.grade([d("critical")])[0] == "F"
    assert report.grade([d("medium")] * 4)[0] == "C"


def test_owasp_summary_marks_manual_and_untested():
    rows = {r["code"]: r for r in report.owasp_summary(
        [{"owasp": "A03", "severity": "high"}], ran={"A03", "A05"})}
    assert rows["A03"]["status"] == "high"
    assert rows["A05"]["status"] == "pass"
    assert rows["A04"]["status"] == "manual"
    assert rows["A10"]["status"] == "not tested"


def test_diff():
    a, b, c = ({"key": k} for k in "abc")
    d = report.diff([a, b], [b, c])
    assert d["new"] == [c] and d["fixed"] == [a] and d["unchanged"] == [b]
