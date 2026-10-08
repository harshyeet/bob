"""Work out which software, and which version, a site runs.

Sources, from strongest to weakest: exact file fingerprints (fingerprints.py),
version banners inside JavaScript files, versioned CDN URLs and file names,
meta generator tags, and server headers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..crawler import SiteMap
from . import fingerprints
from ..models import Confidence, Software

V = r"(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc|pre)\.?\d*)?)"


@dataclass
class Product:
    name: str
    ecosystem: str | None = None   # "npm" -> OSV lookup
    package: str | None = None     # npm package name
    cpe: str | None = None         # vendor:product -> NVD lookup


PRODUCTS = {
    "jquery": Product("jQuery", "npm", "jquery"),
    "jquery-ui": Product("jQuery UI", "npm", "jquery-ui"),
    "bootstrap": Product("Bootstrap", "npm", "bootstrap"),
    "angular": Product("AngularJS", "npm", "angular"),
    "lodash": Product("Lodash", "npm", "lodash"),
    "underscore": Product("Underscore.js", "npm", "underscore"),
    "moment": Product("Moment.js", "npm", "moment"),
    "vue": Product("Vue.js", "npm", "vue"),
    "handlebars": Product("Handlebars", "npm", "handlebars"),
    "dompurify": Product("DOMPurify", "npm", "dompurify"),
    "nginx": Product("nginx", cpe="f5:nginx"),
    "apache": Product("Apache HTTP Server", cpe="apache:http_server"),
    "iis": Product("Microsoft IIS", cpe="microsoft:internet_information_services"),
    "php": Product("PHP", cpe="php:php"),
    "openssl": Product("OpenSSL", cpe="openssl:openssl"),
    "wordpress": Product("WordPress", cpe="wordpress:wordpress"),
    "drupal": Product("Drupal", cpe="drupal:drupal"),
    "tomcat": Product("Apache Tomcat", cpe="apache:tomcat"),
}

# (product key, regex with one version group), searched in JavaScript bodies
JS_BANNERS = [
    ("jquery", re.compile(r"jQuery (?:JavaScript Library )?v" + V)),
    ("jquery-ui", re.compile(r"jQuery UI - v" + V)),
    ("bootstrap", re.compile(r"Bootstrap v" + V)),
    ("angular", re.compile(r"AngularJS v" + V)),
    ("lodash", re.compile(r"(?:@license\s+)?Lodash(?: lodash\.com)? <?" + V + r"|var VERSION\s*=\s*['\"]" + V + r"['\"];[\s\S]{0,200}lodash")),
    ("underscore", re.compile(r"Underscore\.js " + V)),
    ("moment", re.compile(r"//! moment\.js\s+//! version : " + V + r"|hooks\.version\s*=\s*['\"]" + V)),
    ("vue", re.compile(r"Vue\.js v" + V)),
    ("handlebars", re.compile(r"Handlebars(?:\.js)? v" + V)),
    ("dompurify", re.compile(r"DOMPurify " + V)),
]

# versioned file names and CDN paths: jquery-1.12.4.min.js, /npm/lodash@4.17.21/, /ajax/libs/vue/2.6.14/
URL_PATTERNS = [
    (re.compile(r"/(jquery-ui|jquery|bootstrap|angular|lodash|underscore|moment|vue|handlebars|dompurify)"
                r"[-.]" + V + r"(?:\.min)?\.js", re.I), None),
    (re.compile(r"/npm/(jquery-ui|jquery|bootstrap|angular|lodash|underscore|moment|vue|handlebars|dompurify)@" + V,
                re.I), None),
    (re.compile(r"/ajax/libs/(jqueryui|jquery|twitter-bootstrap|angular\.js|lodash\.js|underscore\.js|moment\.js|"
                r"vue|handlebars\.js|dompurify)/" + V, re.I), None),
]
CDNJS_NAMES = {"jqueryui": "jquery-ui", "twitter-bootstrap": "bootstrap", "angular.js": "angular",
               "lodash.js": "lodash", "underscore.js": "underscore", "moment.js": "moment",
               "handlebars.js": "handlebars"}

SERVER_HEADERS = [
    ("nginx", re.compile(r"nginx/" + V, re.I)),
    ("apache", re.compile(r"Apache/" + V, re.I)),
    ("iis", re.compile(r"Microsoft-IIS/" + V, re.I)),
    ("php", re.compile(r"PHP/" + V, re.I)),
    ("openssl", re.compile(r"OpenSSL/" + V, re.I)),
    ("tomcat", re.compile(r"Apache-Coyote/1\.1|Tomcat/" + V, re.I)),
]
DISTRO = re.compile(r"\((Ubuntu|Debian|CentOS|Red Hat|RHEL|Fedora|Rocky|AlmaLinux|Amazon Linux)", re.I)

GENERATORS = [
    ("wordpress", re.compile(r"WordPress " + V)),
    ("drupal", re.compile(r"Drupal (\d+(?:\.\d+)*)")),
]


def _first_group(m: re.Match) -> str | None:
    return next((g for g in m.groups() if g), None)


class Detector:
    def __init__(self):
        self.found: dict[str, Software] = {}

    def add(self, key: str, version: str | None, confidence: Confidence, evidence: str,
            note: str | None = None) -> None:
        prod = PRODUCTS[key]
        sw = self.found.get(key)
        if sw is None:
            sw = self.found[key] = Software(prod.name, version, confidence, [], prod.ecosystem,
                                            prod.cpe)
            sw.__dict__["package"] = prod.package
        rank = ["tentative", "firm", "confirmed"]
        if version and (not sw.version or rank.index(confidence.value) > rank.index(sw.confidence.value)):
            sw.version = version
        if rank.index(confidence.value) > rank.index(sw.confidence.value):
            sw.confidence = confidence
        if evidence not in sw.evidence:
            sw.evidence.append(evidence)
        if note and note not in sw.notes:
            sw.notes.append(note)

    def headers(self, url: str, headers: dict[str, str]) -> None:
        for h in ("server", "x-powered-by"):
            value = headers.get(h, "")
            for key, rx in SERVER_HEADERS:
                m = rx.search(value)
                if not m:
                    continue
                note = None
                if (d := DISTRO.search(value)):
                    note = (f"{d.group(1)} backports security fixes without changing the version number, "
                            "so this version may already be patched. Check the distro's package version.")
                self.add(key, _first_group(m), Confidence.FIRM, f"{h}: {value}", note)

    def script(self, url: str, body: str) -> None:
        hit = fingerprints.lookup(body)
        if hit and hit[0] in PRODUCTS:
            pkg, versions = hit
            shown = versions[0] if len(versions) == 1 else f"{versions[0]}–{versions[-1]}"
            self.add(pkg, versions[0], Confidence.CONFIRMED,
                     f"{url} is byte-for-byte the official {PRODUCTS[pkg].name} {shown} build",
                     None if len(versions) == 1 else
                     f"Versions {', '.join(versions)} ship identical files; the oldest is assumed.")
            return
        head = body[:3000]
        for key, rx in JS_BANNERS:
            m = rx.search(head) or (rx.search(body[:200000]) if key in ("lodash", "moment") else None)
            if m:
                self.add(key, _first_group(m), Confidence.FIRM, f"version banner in {url}")

    def url(self, url: str) -> None:
        for rx, _ in URL_PATTERNS:
            m = rx.search(url)
            if m:
                key = CDNJS_NAMES.get(m.group(1).lower(), m.group(1).lower())
                if key in PRODUCTS:
                    self.add(key, m.group(2), Confidence.FIRM, f"versioned URL {url}")

    def html(self, url: str, body: str, meta: dict[str, str]) -> None:
        gen = meta.get("generator", "")
        for key, rx in GENERATORS:
            m = rx.search(gen)
            if m:
                self.add(key, m.group(1), Confidence.FIRM, f'<meta name="generator" content="{gen}"> on {url}')
        m = re.search(r"/wp-includes/[^\"'?]+\?ver=" + V, body)
        if m:
            self.add("wordpress", m.group(1), Confidence.TENTATIVE, f"wp-includes asset ?ver={m.group(1)} on {url}")


def detect(site: SiteMap) -> Detector:
    d = Detector()
    for page in site.pages.values():
        d.headers(page.url, page.exchange.response_headers)
        if page.parsed:
            d.html(page.url, page.exchange.response_body, page.parsed.meta)
    for url, ex in site.scripts.items():
        d.url(url)
        if ex.status == 200:
            d.script(url, ex.response_body)
    for _, src, _ in site.external_scripts:
        d.url(src)
    return d
