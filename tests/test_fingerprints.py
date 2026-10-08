from pathlib import Path

from bob.cve import fingerprints

JQ = (Path(__file__).parent / "fixtures" / "jquery-1.12.4.min.js").read_text()


def test_exact_match():
    assert fingerprints.lookup(JQ) == ("jquery", ["1.12.4"])


def test_still_matches_without_banner_or_whitespace_changes():
    stripped = JQ.split("*/", 1)[1]           # banner removed
    assert fingerprints.lookup("\n\n" + stripped + "\n") == ("jquery", ["1.12.4"])


def test_modified_file_does_not_match():
    assert fingerprints.lookup(JQ.replace("jQuery", "jQueri", 1).split("*/", 1)[1] + "x=1;") is None


def test_small_files_ignored():
    assert fingerprints.lookup("var a=1;") is None
