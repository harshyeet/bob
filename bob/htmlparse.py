"""Pull links, forms, scripts and meta tags out of HTML with the stdlib parser."""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

LINK_ATTRS = {
    "a": "href", "area": "href", "link": "href", "iframe": "src", "frame": "src",
    "img": "src", "source": "src", "embed": "src",
}


@dataclass
class FormField:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class ParsedForm:
    action: str
    method: str
    fields: list[FormField] = field(default_factory=list)

    @property
    def has_password(self) -> bool:
        return any(f.type == "password" for f in self.fields)


@dataclass
class ParsedScript:
    src: str | None
    integrity: str | None
    crossorigin: str | None
    inline: str = ""


@dataclass
class ParsedPage:
    links: list[str] = field(default_factory=list)
    stylesheets: list[tuple[str, str | None]] = field(default_factory=list)
    forms: list[ParsedForm] = field(default_factory=list)
    scripts: list[ParsedScript] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)
    comments: list[str] = field(default_factory=list)
    title: str = ""


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = ParsedPage()
        self._form: ParsedForm | None = None
        self._script: ParsedScript | None = None
        self._in_title = False
        self._textarea: FormField | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in LINK_ATTRS and a.get(LINK_ATTRS[tag]):
            url = a[LINK_ATTRS[tag]]
            if tag == "link" and "stylesheet" in a.get("rel", "").lower():
                self.out.stylesheets.append((url, a.get("integrity")))
            self.out.links.append(url)
        if tag == "form":
            self._form = ParsedForm(action=a.get("action", ""), method=(a.get("method") or "get").lower())
            self.out.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and a.get("name"):
            fld = FormField(a["name"], (a.get("type") or ("textarea" if tag == "textarea" else "text")).lower(),
                            a.get("value", ""))
            if self._form is not None:
                self._form.fields.append(fld)
            if tag == "textarea":
                self._textarea = fld
        elif tag == "script":
            self._script = ParsedScript(a.get("src") or None, a.get("integrity") or None,
                                        a.get("crossorigin") or None)
            self.out.scripts.append(self._script)
        elif tag == "meta" and a.get("name"):
            self.out.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._script = None
        elif tag == "title":
            self._in_title = False
        elif tag == "textarea":
            self._textarea = None

    def handle_data(self, data):
        if self._script is not None and self._script.src is None:
            self._script.inline += data
        elif self._in_title:
            self.out.title += data
        elif self._textarea is not None:
            self._textarea.value += data

    def handle_comment(self, data):
        self.out.comments.append(data.strip())


def parse(html: str) -> ParsedPage:
    p = _Parser()
    try:
        p.feed(html)
        p.close()
    except Exception:  # broken markup: keep whatever was parsed
        pass
    return p.out
