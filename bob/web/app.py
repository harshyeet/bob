"""bob's web interface. Runs on 127.0.0.1 only.

Two protections matter because this app can start scans:
- Host header allow-list: a website can't use DNS rebinding to talk to it.
- CSRF token on every POST: a website can't submit its forms from your browser.
"""
from __future__ import annotations

import asyncio
import base64
import json
import random
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape

from .. import __version__, report, verify
from ..models import OWASP
from ..checks import load_all
from ..config import Settings, settings as default_settings
from ..db import Database
from ..scanner import MODES, Scanner, ScanManager

HERE = Path(__file__).parent


def create_app(cfg: Settings = default_settings, db: Database | None = None,
               scanner: Scanner | None = None) -> FastAPI:
    db = db or Database(cfg.db_path)
    scanner = scanner or Scanner(db, cfg)
    manager = ScanManager(scanner)
    csrf_token = secrets.token_urlsafe(32)
    allowed_hosts = {"127.0.0.1", "localhost", "[::1]"}

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db, app.state.manager, app.state.csrf = db, manager, csrf_token
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(version=__version__, csrf=csrf_token, modes=MODES, stars=STARS,
                                 verdicts=VERDICTS, severities=report.SEVERITIES, owasp_names=OWASP)
    templates.env.filters["host"] = _host
    templates.env.filters["ago"] = _ago
    templates.env.filters["md"] = _md
    templates.env.filters["pct"] = _pct
    templates.env.filters["duration"] = lambda s: f"{s:.0f}s" if s < 120 else f"{s / 60:.0f} min"

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0]
        if host not in allowed_hosts:
            return Response("bob only answers on localhost.", status_code=421)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin and urlsplit(origin).hostname not in {"127.0.0.1", "localhost", "::1"}:
                return Response("Cross-site request refused.", status_code=403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        # no-referrer would make browsers send "Origin: null" on our own forms, which the check above refuses.
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    def check_csrf(token: str) -> None:
        if not secrets.compare_digest(token or "", csrf_token):
            raise HTTPException(403, "Missing or wrong form token. Reload the page and try again.")

    def render(request: Request, name: str, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx)

    # ---- dashboard -------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        return render(request, "dashboard.html", domains=db.domains(), scans=db.scans(limit=20))

    # ---- domains ---------------------------------------------------------
    @app.get("/domains", response_class=HTMLResponse)
    def domains(request: Request, error: str = ""):
        rows = [{**d, "ins": verify.instructions(d["name"], d["token"])} for d in db.domains()]
        return render(request, "domains.html", domains=rows, error=error)

    @app.post("/domains")
    def add_domain(name: str = Form(...), subdomains: bool = Form(False), token: str = Form("")):
        check_csrf(token)
        try:
            domain = verify.normalize_domain(name)
            if verify.is_ip(domain):
                raise verify.VerificationError("IP addresses can't hold TXT records; add a domain name")
            if verify.is_local(domain):
                raise verify.VerificationError("localhost doesn't need verifying; just scan it")
        except verify.VerificationError as e:
            return RedirectResponse(f"/domains?error={_q(str(e))}", status_code=303)
        existing = db.domain(domain)
        db.add_domain(domain, existing["token"] if existing else verify.new_token(), subdomains)
        return RedirectResponse(f"/domains#d-{domain}", status_code=303)

    @app.post("/domains/{name}/verify")
    async def verify_domain(name: str, token: str = Form("")):
        check_csrf(token)
        d = db.domain(name)
        if not d:
            raise HTTPException(404)
        try:
            ok = await verify.check(name, d["token"], scanner.txt_lookup)
        except verify.VerificationError as e:
            return RedirectResponse(f"/domains?error={_q(str(e))}#d-{name}", status_code=303)
        db.mark_domain(name, ok)
        if not ok:
            ins = verify.instructions(name, d["token"])
            return RedirectResponse(
                f"/domains?error={_q(f'No matching TXT record at {ins.record_name} yet. DNS changes can take a few minutes.')}#d-{name}",
                status_code=303)
        return RedirectResponse(f"/domains#d-{name}", status_code=303)

    @app.post("/domains/{name}/delete")
    def delete_domain(name: str, token: str = Form("")):
        check_csrf(token)
        db.delete_domain(name)
        return RedirectResponse("/domains", status_code=303)

    # ---- scans -----------------------------------------------------------
    @app.get("/scans/new", response_class=HTMLResponse)
    def new_scan(request: Request, target: str = "", error: str = ""):
        verified = [d for d in db.domains() if d["verified_at"]]
        checks = sorted(load_all().values(), key=lambda c: (c.active, c.owasp, c.name))
        return render(request, "new_scan.html", verified=verified, target=target, error=error,
                      checks=checks, cfg=cfg)

    @app.post("/scans")
    async def start_scan(target: str = Form(...), mode: str = Form("quick"), rps: float = Form(8),
                   max_pages: int = Form(150), allow_post: bool = Form(False),
                   offline: bool = Form(False), confirm: bool = Form(False), token: str = Form("")):
        check_csrf(token)
        if mode not in MODES:
            mode = "quick"
        target = target.strip()
        if "://" not in target:
            target = "https://" + target
        host = urlsplit(target).hostname or ""
        if not confirm:
            return RedirectResponse(f"/scans/new?target={_q(target)}&error={_q('Confirm that you own this site or are allowed to test it.')}",
                                    status_code=303)
        if not verify.is_local(host) and not verify.covering_domain(host, db.domains()):
            return RedirectResponse(f"/scans/new?target={_q(target)}&error={_q(f'{host} is not covered by a verified domain. Verify it first.')}",
                                    status_code=303)
        options = {"rps": max(0.5, min(rps, cfg.max_requests_per_second)),
                   "max_pages": max(1, min(max_pages, 1000)),
                   "allow_post": allow_post, "offline": offline}
        sid = db.create_scan(target, mode, options)
        manager.start(sid)
        return RedirectResponse(f"/scans/{sid}", status_code=303)

    def _scan_or_404(sid: int) -> dict:
        s = db.scan(sid)
        if not s:
            raise HTTPException(404, "No such scan")
        return s

    def report_context(sid: int) -> dict:
        s = _scan_or_404(sid)
        findings = db.findings(sid)
        previous = next((p for p in db.scans(s["target"]) if p["id"] < sid and p["status"] == "done"), None)
        changes = report.diff(db.findings(previous["id"]), findings) if previous else None
        return {
            "scan": s, "findings": findings, "software": db.software(sid),
            "counts": report.counts(findings), "owasp": report.owasp_summary(findings, set(s["stats"].get("owasp_ran", []))),
            "previous": previous, "changes": changes, "generated": time.strftime("%Y-%m-%d %H:%M"),
        }

    @app.get("/scans/{sid}", response_class=HTMLResponse)
    def scan_page(request: Request, sid: int):
        s = _scan_or_404(sid)
        if s["status"] in ("queued", "running"):
            return render(request, "progress.html", scan=s)
        return render(request, "report.html", **report_context(sid), standalone=False)

    @app.get("/scans/{sid}/events")
    async def scan_events(request: Request, sid: int, after: int = 0):
        _scan_or_404(sid)

        async def stream():
            last = after
            while True:
                if await request.is_disconnected():
                    return
                for e in db.events(sid, last):
                    last = e["id"]
                    yield f"id: {e['id']}\nevent: {e['kind']}\ndata: {json.dumps(e['data'])}\n\n"
                    if e["kind"] in ("done", "error"):
                        return
                await asyncio.sleep(0.4)

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store"})

    @app.post("/scans/{sid}/cancel")
    def cancel_scan(sid: int, token: str = Form("")):
        check_csrf(token)
        manager.cancel(sid)
        return RedirectResponse(f"/scans/{sid}", status_code=303)

    @app.post("/scans/{sid}/delete")
    def delete_scan(sid: int, token: str = Form("")):
        check_csrf(token)
        if manager.running(sid):
            raise HTTPException(409, "Cancel the scan before deleting it.")
        db.delete_scan(sid)
        return RedirectResponse("/", status_code=303)

    @app.get("/scans/{sid}/export")
    def export_scan(request: Request, sid: int):
        ctx = report_context(sid)
        static = HERE / "static"
        html = templates.get_template("export.html").render(
            request=request, **ctx, standalone=True, inline_css=_inline_fonts((static / "style.css").read_text()),
            inline_js=(static / "report.js").read_text(), inline_theme=(static / "theme.js").read_text())
        host = urlsplit(ctx["scan"]["target"]).hostname or "site"
        name = f"bob-report-{host}-{sid}.html"
        return HTMLResponse(html, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/scans/{sid}/report.json")
    def scan_json(sid: int):
        ctx = report_context(sid)
        return JSONResponse({k: ctx[k] for k in ("scan", "findings", "software", "counts", "owasp")})

    return app


def _q(s: str) -> str:
    from urllib.parse import quote
    return quote(s, safe="")


# A fixed star field, so every page shows the same sky.
_rng = random.Random(1987)
STARS = [(round(_rng.uniform(0, 100), 2), round(_rng.uniform(0, 100), 2), _rng.choice([1, 1, 1, 1.5, 2]),
          round(_rng.uniform(0, 4.5), 2)) for _ in range(80)]
STARS = [s for s in STARS if not (s[0] < 22 and s[1] < 14)]  # keep the logo clear

VERDICTS = {
    "A": "Nothing serious found.",
    "B": "A few things to tidy up.",
    "C": "Real problems worth fixing soon.",
    "D": "Serious problems. Fix these soon.",
    "F": "Critical problems. Fix these now.",
}


def _host(url: str) -> str:
    """The part of a URL people recognise: host, port and any path."""
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    return (parts.netloc or url) + path


def _inline_fonts(css: str) -> str:
    """Embed the bundled fonts so a downloaded report looks the same offline."""
    def embed(m: re.Match) -> str:
        data = (HERE / "static" / "fonts" / m.group(1)).read_bytes()
        return f"url(data:font/woff2;base64,{base64.b64encode(data).decode()})"
    return re.sub(r"url\(/static/fonts/([\w.-]+\.woff2)\)", embed, css)


def _md(text: str) -> Markup:
    """Escape text, then render `backticks` as code. Nothing else is interpreted."""
    escaped = str(escape(text or ""))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped))


def _pct(p: float) -> str:
    """Probability as a percentage that never rounds to a false 0% or 100%."""
    if p >= 0.999:
        return ">99.9%"
    if p < 0.001:
        return "<0.1%"
    return f"{p * 100:.1f}%"


def _ago(ts: float | None) -> str:
    if not ts:
        return "never"
    d = time.time() - ts
    if d < 60:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return time.strftime("%Y-%m-%d", time.localtime(ts))
