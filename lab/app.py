"""Test lab: one app, two personalities.

create_app(vulnerable=True) has one known bug per bob check; create_app(False)
is the same site with every bug fixed. Tests scan both: bob must find each bug
in the first and nothing in the second.

The dangerous bugs are simulated (command injection, file reads) so the lab
cannot hurt the machine it runs on. It binds to 127.0.0.1 only.
"""
from __future__ import annotations

import asyncio
import html
import re
import sqlite3

from jinja2.sandbox import SandboxedEnvironment
from starlette.responses import RedirectResponse

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

JQUERY = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "jquery-1.12.4.min.js"

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title} - Acme Widgets</title>
{head}</head>
<body>
<nav><a href="/">Home</a> <a href="/about">About</a> <a href="/products">Products</a>
<a href="/search">Search</a> <a href="/login">Log in</a> <a href="/contact">Contact</a> <a href="/session">Session</a></nav>
<main>{body}</main>
{cdn}{vendor}
<script src="/static/app.js"></script>
</body></html>"""


def create_app(vulnerable: bool = True) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL);"
                     "INSERT INTO items VALUES (1, 'Hammer', 9.5), (2, 'Wrench', 7.25);")
    app.state.vulnerable = vulnerable

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        if vulnerable:
            response.headers["Server"] = "nginx/1.18.0"
            response.headers["X-Powered-By"] = "PHP/7.4.3"
        else:
            response.headers["Server"] = "nginx"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    def page(title: str, body: str, head: str = "") -> HTMLResponse:
        # Vulnerable: an outdated Lodash with no integrity check. Fixed: current release, pinned by hash.
        cdn = ('<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>' if vulnerable else
               '<script src="https://cdn.jsdelivr.net/npm/lodash@4.18.1/lodash.min.js"'
               ' integrity="sha384-jC7q3III065vSuJ5pJ5KABQTNoQYM3PkN9JDtaoCro/okpUkD6IKqkYr3D8hXxBp"'
               ' crossorigin="anonymous"></script>')
        vendor = '<script src="/static/vendor.js"></script>' if vulnerable else ""
        return HTMLResponse(PAGE.format(title=html.escape(title), body=body, head=head, cdn=cdn, vendor=vendor))

    @app.get("/")
    def home():
        links = [("/products?category=tools", "Tools"), ("/report?year=2026", "Report"),
                 ("/uploads/", "Uploads"), ("/greet?name=friend", "Greet"), ("/ping?host=127.0.0.1", "Ping"),
                 ("/download?file=report.txt", "Download report"), ("/go?next=/about", "About us")]
        if vulnerable:
            links.append(("/preview?url=https://example.com", "Preview"))
        items = "".join(f'<li><a href="{href}">{label}</a></li>' for href, label in links)
        return page("Home", f"<h1>Acme Widgets</h1><p>Quality widgets since 1999.</p><ul>{items}</ul>")

    @app.get("/session")
    def session():
        r = page("Session", "<p>Session started.</p>")
        r.set_cookie("sessionid", "lab-session", httponly=not vulnerable, secure=not vulnerable,
                     samesite=None if vulnerable else "lax")
        r.set_cookie("theme", "light")
        return r

    @app.get("/about")
    def about():
        return page("About", "<h1>About us</h1><p>We make widgets.</p>")

    @app.get("/products")
    def products(category: str = "all"):
        return page("Products", f"<h1>Products</h1><p>Category: {html.escape(category)}</p>"
                                '<ul><li><a href="/item?id=1">Hammer</a></li>'
                                '<li><a href="/item?id=2">Wrench</a></li></ul>')

    @app.get("/item")
    def item(id: str = "1"):
        try:
            if vulnerable:
                row = db.execute("SELECT name, price FROM items WHERE id = " + id).fetchone()
            else:
                row = db.execute("SELECT name, price FROM items WHERE id = ?", (id,)).fetchone()
        except sqlite3.Error as e:
            if vulnerable:
                return HTMLResponse(f"<p>sqlite3.OperationalError: {html.escape(str(e))}</p>", status_code=500)
            row = None
        if not row:
            return page("Item", "<h1>Not found</h1><p>No such item.</p>")
        return page("Item", f"<h1>{row[0]}</h1><p>Price: ${row[1]:.2f}</p>")

    @app.get("/greet")
    def greet(name: str = "friend"):
        if vulnerable:
            # Sandboxed, so {{7*7}} evaluates but code execution is blocked.
            text = SandboxedEnvironment().from_string("Hello " + name + "!").render()
        else:
            text = SandboxedEnvironment(autoescape=True).from_string("Hello {{ n }}!").render(n=name)
        return page("Greeting", f"<p>{text}</p>")

    @app.get("/ping")
    async def ping(host: str = "127.0.0.1"):
        # Simulated shell: the vulnerable version "runs" a sleep that follows a
        # shell separator. Nothing is ever executed.
        if vulnerable:
            m = re.search(r"(?:;|\||&&|\$\(|`|\n)\s*sleep (\d+)", host)
            if m:
                await asyncio.sleep(min(int(m.group(1)), 10))
        return page("Ping", f"<pre>PING {html.escape(host)}: 1 packet transmitted, 1 received</pre>")

    FILES = {"report.txt": "Quarterly report: widgets up 4%.",
             "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"}

    @app.get("/download")
    def download(file: str = "report.txt"):
        # Simulated filesystem: the vulnerable version resolves ../ like a real path join.
        if vulnerable:
            path = file
            if "../" in path or path.startswith("/"):
                path = "/" + path.replace("../", "").lstrip("/").replace("....//", "")
            content = FILES.get(path) or FILES.get(path.lstrip("/"))
        else:
            content = FILES.get(file) if "/" not in file else None
        if content is None:
            return PlainTextResponse("not found", status_code=404)
        return PlainTextResponse(content)

    @app.get("/go")
    def go(next: str = "/"):
        if not vulnerable and (not next.startswith("/") or next.startswith("//")):
            next = "/"
        return RedirectResponse(next, status_code=302)

    @app.get("/preview")
    def preview(url: str = "https://example.com"):
        return page("Preview", f"<p>Link preview for {html.escape(url)} is not available.</p>")

    @app.get("/search")
    def search(q: str = ""):
        shown = q if vulnerable else html.escape(q)
        result = f"<p>No results for <b>{shown}</b></p>" if q else ""
        return page("Search", '<h1>Search</h1><form action="/search"><input name="q"><button>Go</button></form>' + result)

    @app.get("/contact")
    def contact():
        token = "" if vulnerable else '<input type="hidden" name="csrf_token" value="lab-csrf">'
        return page("Contact", '<h1>Contact</h1><form method="post" action="/contact">' + token +
                               '<input name="email"><textarea name="message"></textarea>'
                               '<button>Send</button></form>')

    @app.post("/contact")
    def contact_post():
        return page("Contact", "<p>Thanks!</p>")

    @app.get("/static/app.js")
    def app_js():
        js = "fetch('/api/me', {credentials: 'include'});\nfetch('/api/items').then(r => r.json()).then(console.log);\n"
        if vulnerable:
            # AWS's own documentation example key, not a real credential.
            js += "const s3 = {accessKeyId: 'AKIAIOSFODNN7EXAMPLE', region: 'us-east-1'};\n"
            js += "//# sourceMappingURL=app.js.map\n"
        return Response(js, media_type="application/javascript")

    @app.get("/static/vendor.js")
    def vendor_js():
        # jQuery 1.12.4 with its version banner removed: only a fingerprint can identify it.
        if not vulnerable:
            return PlainTextResponse("not found", status_code=404)
        js = JQUERY.read_text().split("*/", 1)[1]
        return Response(js, media_type="application/javascript")

    @app.get("/static/app.js.map")
    def app_map():
        if not vulnerable:
            return PlainTextResponse("not found", status_code=404)
        return JSONResponse({"version": 3, "sources": ["src/app.ts"], "mappings": ""})

    @app.get("/api/me")
    def me(request: Request):
        r = JSONResponse({"user": "alice", "email": "alice@acme.test", "csrf": "lab-token"})
        origin = request.headers.get("origin")
        if vulnerable and origin:
            r.headers["Access-Control-Allow-Origin"] = origin
            r.headers["Access-Control-Allow-Credentials"] = "true"
        return r

    @app.get("/api/items")
    def items():
        return [{"id": 1, "name": "Hammer"}, {"id": 2, "name": "Wrench"}]

    @app.get("/robots.txt")
    def robots():
        return PlainTextResponse("User-agent: *\nDisallow: /internal/\nSitemap: /sitemap.xml\n")

    @app.get("/sitemap.xml")
    def sitemap(request: Request):
        base = str(request.base_url).rstrip("/")
        return Response(f'<?xml version="1.0"?><urlset><url><loc>{base}/about</loc></url>'
                        f'<url><loc>{base}/products</loc></url></urlset>',
                        media_type="application/xml")

    @app.get("/internal/")
    def internal():
        return page("Internal", "<p>Staff only.</p>")

    @app.get("/uploads/")
    def uploads():
        if vulnerable:
            return HTMLResponse("<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1>"
                                '<a href="../">../</a><a href="report.pdf">report.pdf</a></body></html>')
        return page("Uploads", "<p>Nothing to see.</p>")

    @app.get("/report")
    def report(year: str = "2026"):
        if vulnerable and not year.isdigit():
            return HTMLResponse('Traceback (most recent call last):\n  File "/srv/acme/reports.py", line 42, in report\n'
                                f"    int({year!r})\nValueError: invalid literal for int()", status_code=500)
        return page("Report", f"<p>Report for {html.escape(year)}</p>")

    if vulnerable:
        @app.get("/.git/HEAD")
        def git_head():
            return PlainTextResponse("ref: refs/heads/main\n")

        @app.get("/.git/config")
        def git_config():
            return PlainTextResponse("[core]\n\trepositoryformatversion = 0\n")

        @app.get("/.env")
        def dotenv():
            return PlainTextResponse("APP_ENV=production\nDB_HOST=db\nDB_PASSWORD=lab-not-a-real-password\n")

        @app.get("/phpinfo.php")
        def phpinfo():
            return HTMLResponse("<html><head><title>PHP 7.4.3 - phpinfo()</title></head><body>phpinfo()</body></html>")
    else:
        # The fixed lab answers 200 for unknown paths, like many real sites do.
        # Checks must not mistake this page for a real file.
        @app.get("/{path:path}")
        def soft_404(path: str):
            return page("Not found", f"<h1>Page not found</h1><p>Sorry, {html.escape(path)} does not exist.</p>")

    return app


def create_fixed_app() -> FastAPI:
    """The fixed twin, for `uvicorn --factory lab.app:create_fixed_app`."""
    return create_app(vulnerable=False)
