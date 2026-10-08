from bob.cve.detect import Detector
from bob.models import Confidence


def test_server_headers_and_distro_note():
    d = Detector()
    d.headers("u", {"server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3"})
    assert d.found["apache"].version == "2.4.41"
    assert "backports" in d.found["apache"].notes[0]
    assert d.found["php"].version == "7.4.3"
    assert d.found["php"].cpe == "php:php"


def test_js_banners():
    d = Detector()
    d.script("a.js", "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(){}")
    d.script("b.js", "/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */")
    assert d.found["jquery"].version == "1.12.4"
    assert d.found["bootstrap"].version == "3.3.7"
    assert d.found["jquery"].ecosystem == "npm"


def test_urls():
    d = Detector()
    d.url("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js")
    d.url("https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js")
    d.url("https://example.com/js/jquery-3.4.1.min.js")
    assert {k: v.version for k, v in d.found.items()} == {"lodash": "4.17.15", "moment": "2.29.1", "jquery": "3.4.1"}


def test_generator():
    d = Detector()
    d.html("u", "", {"generator": "WordPress 5.8"})
    assert d.found["wordpress"].version == "5.8"
    assert d.found["wordpress"].confidence == Confidence.FIRM


def test_merge_keeps_evidence():
    d = Detector()
    d.url("https://x/npm/jquery@1.12.4/dist/jquery.min.js")
    d.script("https://x/npm/jquery@1.12.4/dist/jquery.min.js", "/*! jQuery v1.12.4 */")
    assert len(d.found["jquery"].evidence) == 2
def test_prerelease():
    d = Detector()
    d.url("https://x/js/vue-2.0.0-rc.3.min.js")
    assert d.found["vue"].version == "2.0.0-rc.3"


def test_fingerprint_beats_banner():
    from pathlib import Path
    js = (Path(__file__).parent / "fixtures" / "jquery-1.12.4.min.js").read_text().split("*/", 1)[1]
    d = Detector()
    d.script("https://x/static/app-lib.js", js)       # no banner, no version in the name
    assert d.found["jquery"].version == "1.12.4"
    assert d.found["jquery"].confidence == Confidence.CONFIRMED
