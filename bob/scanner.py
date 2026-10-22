"""Runs one scan from start to finish and records progress as events."""
from __future__ import annotations

import asyncio
import time
import traceback
from typing import Callable

from . import report, verify
from .checks import Context, load_all
from .config import Settings, settings as default_settings
from .crawler import Crawler
from .cve.vulndb import VulnDB
from .db import Database
from .http import Cancelled, Client
from .scope import Scope, ScopeError

MODES = {"quick": "Passive checks only: crawl and inspect, no test inputs.",
         "full": "Passive checks plus active tests (XSS, SQL injection, etc.) with harmless inputs."}


class ScanError(Exception):
    pass


class Scanner:
    def __init__(self, db: Database, cfg: Settings = default_settings,
                 vulndb_factory: Callable[[], VulnDB | None] | None = None,
                 txt_lookup=verify.dns_txt):
        self.db = db
        self.cfg = cfg
        self.vulndb_factory = vulndb_factory or (lambda: VulnDB(db))
        self.txt_lookup = txt_lookup
        self.clients: dict[int, Client] = {}

    def emit(self, scan_id: int, kind: str, **data) -> None:
        self.db.add_event(scan_id, kind, data)

    def cancel(self, scan_id: int) -> bool:
        client = self.clients.get(scan_id)
        if client:
            client.cancelled = True
            return True
        return False

    async def run(self, scan_id: int) -> None:
        scan = self.db.scan(scan_id)
        started = time.time()
        self.db.set_status(scan_id, "running")
        vulndb = None
        try:
            options = scan["options"]
            scope = Scope.for_target(scan["target"])
            self.emit(scan_id, "stage", stage="verify", message=f"Checking ownership of {scope.host}")
            try:
                await verify.authorize(scope.host, self.db.domains(), self.txt_lookup)
            except verify.VerificationError as e:
                raise ScanError(str(e)) from None
            await scope.pin()
            self.emit(scan_id, "stage", stage="crawl",
                      message=f"Crawling {scope.origin} (pinned to {', '.join(scope.pins.values())})")

            rps = min(float(options.get("rps") or self.cfg.requests_per_second), self.cfg.max_requests_per_second)
            client = Client(scope, self.cfg, rps=rps)
            self.clients[scan_id] = client
            async with client:
                count = 0

                def on_page(page):
                    nonlocal count
                    count += 1
                    self.emit(scan_id, "page", url=page.url, status=page.status, n=count)

                site = await Crawler(client, max_pages=int(options.get("max_pages") or self.cfg.max_pages),
                                     max_depth=self.cfg.max_depth, on_page=on_page).crawl()
                if not site.pages:
                    raise ScanError(_unreachable(scope.origin, site.errors))
                self.emit(scan_id, "stage", stage="checks",
                          message=f"Crawled {len(site.pages)} pages, {len(site.points)} inputs, "
                                  f"{len(site.scripts)} scripts")
                vulndb = None if options.get("offline") else self.vulndb_factory()
                ctx = Context(client, site, options, vulndb=vulndb)
                findings, ran = await self._checks(scan_id, scan["mode"], ctx, options)
                stats_requests = client.sent

            merged = [f.to_dict() for f in report.merge(findings)]
            software = [s.to_dict() for s in ctx.software]
            self.db.save_results(scan_id, merged, software)
            letter, score = report.grade(merged)
            self.db.set_stats(scan_id, {
                "pages": len(site.pages), "inputs": len(site.points), "scripts": len(site.scripts),
                "requests": stats_requests, "duration": round(time.time() - started, 1),
                "counts": report.counts(merged), "grade": letter, "score": score, "owasp_ran": sorted(ran),
                "crawl_errors": site.errors[:20], "skipped_unsafe": site.skipped_unsafe[:20],
                "redirects_out": site.redirects_out[:20], "pins": scope.pins,
            })
            self.db.set_status(scan_id, "done")
            self.emit(scan_id, "done", grade=letter, score=score, findings=len(merged))
        except Cancelled:
            self.db.set_status(scan_id, "cancelled")
            self.emit(scan_id, "done", cancelled=True)
        except (ScanError, ScopeError) as e:
            self.db.set_status(scan_id, "failed", str(e))
            self.emit(scan_id, "error", message=str(e))
        except Exception as e:  # report unexpected failures instead of hanging the UI
            self.db.set_status(scan_id, "failed", f"{e.__class__.__name__}: {e}")
            self.emit(scan_id, "error", message=f"Internal error: {e.__class__.__name__}: {e}",
                      trace=traceback.format_exc()[-2000:])
        finally:
            self.clients.pop(scan_id, None)
            if vulndb is not None:
                await vulndb.close()

    async def _checks(self, scan_id: int, mode: str, ctx: Context, options: dict):
        registry = load_all()
        selected = options.get("checks")
        findings, ran = [], set()
        for info in registry.values():
            if info.active and mode != "full":
                continue
            if selected and info.id not in selected:
                continue
            self.emit(scan_id, "check", id=info.id, name=info.name, state="running")
            try:
                result = await info.fn(ctx)
            except Cancelled:
                raise
            except Exception as e:
                self.emit(scan_id, "check", id=info.id, name=info.name, state="error",
                          message=f"{e.__class__.__name__}: {e}")
                continue
            ran.add(info.owasp)
            findings.extend(result)
            for f in result:
                self.emit(scan_id, "finding", title=f.title, severity=f.severity.value, url=f.url)
            self.emit(scan_id, "check", id=info.id, name=info.name, state="done", found=len(result))
        return findings, ran


class ScanManager:
    """Keeps scans running in the background of the web server."""

    def __init__(self, scanner: Scanner):
        self.scanner = scanner
        self.tasks: dict[int, asyncio.Task] = {}

    def start(self, scan_id: int) -> None:
        task = asyncio.create_task(self.scanner.run(scan_id))
        self.tasks[scan_id] = task
        task.add_done_callback(lambda _: self.tasks.pop(scan_id, None))

    def cancel(self, scan_id: int) -> bool:
        return self.scanner.cancel(scan_id)

    def running(self, scan_id: int) -> bool:
        return scan_id in self.tasks


def _unreachable(origin: str, errors: list[str]) -> str:
    """Explain a scan that couldn't load a single page, instead of grading an empty result."""
    reason = next((e.rsplit(": ", 1)[-1] for e in errors if not e.startswith("robots.txt")), "no response")
    msg = f"Couldn't load {origin}/ ({reason}), so there was nothing to test. Check that the site is running"
    if origin.startswith("https://"):
        return msg + " and whether it uses http:// rather than https://."
    return msg + " and the address is right."
