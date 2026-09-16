"""SQLite storage for verified domains, scans, findings and events."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    name TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    include_subdomains INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    verified_at REAL,
    last_checked REAL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    finished_at REAL,
    stats TEXT NOT NULL DEFAULT '{}',
    error TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS software (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY,
    at REAL NOT NULL,
    data TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: Path | str):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur

    def _all(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    def _one(self, sql: str, args: tuple = ()) -> dict | None:
        rows = self._all(sql, args)
        return rows[0] if rows else None

    # domains
    def add_domain(self, name: str, token: str, include_subdomains: bool) -> None:
        self._exec(
            "INSERT INTO domains (name, token, include_subdomains, created_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(name) DO UPDATE SET include_subdomains = excluded.include_subdomains",
            (name, token, int(include_subdomains), time.time()))

    def domain(self, name: str) -> dict | None:
        return self._one("SELECT * FROM domains WHERE name = ?", (name,))

    def domains(self) -> list[dict]:
        return self._all("SELECT * FROM domains ORDER BY name")

    def mark_domain(self, name: str, verified: bool) -> None:
        now = time.time()
        self._exec("UPDATE domains SET verified_at = ?, last_checked = ? WHERE name = ?",
                   (now if verified else None, now, name))

    def delete_domain(self, name: str) -> None:
        self._exec("DELETE FROM domains WHERE name = ?", (name,))

    # scans
    def create_scan(self, target: str, mode: str, options: dict) -> int:
        cur = self._exec(
            "INSERT INTO scans (target, mode, options, status, created_at) VALUES (?, ?, ?, 'queued', ?)",
            (target, mode, json.dumps(options), time.time()))
        return int(cur.lastrowid)

    def set_status(self, scan_id: int, status: str, error: str | None = None) -> None:
        finished = time.time() if status in ("done", "failed", "cancelled") else None
        self._exec("UPDATE scans SET status = ?, error = ?, finished_at = COALESCE(?, finished_at) WHERE id = ?",
                   (status, error, finished, scan_id))

    def set_stats(self, scan_id: int, stats: dict) -> None:
        self._exec("UPDATE scans SET stats = ? WHERE id = ?", (json.dumps(stats), scan_id))

    def scan(self, scan_id: int) -> dict | None:
        row = self._one("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if row:
            row["options"] = json.loads(row["options"])
            row["stats"] = json.loads(row["stats"])
        return row

    def scans(self, target: str | None = None, limit: int = 100) -> list[dict]:
        if target:
            rows = self._all("SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?", (target, limit))
        else:
            rows = self._all("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["options"] = json.loads(r["options"])
            r["stats"] = json.loads(r["stats"])
        return rows

    def delete_scan(self, scan_id: int) -> None:
        self._exec("DELETE FROM scans WHERE id = ?", (scan_id,))

    # results
    def save_results(self, scan_id: int, findings: list[dict], software: list[dict]) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            self._conn.execute("DELETE FROM software WHERE scan_id = ?", (scan_id,))
            self._conn.executemany("INSERT INTO findings (scan_id, data) VALUES (?, ?)",
                                   [(scan_id, json.dumps(f)) for f in findings])
            self._conn.executemany("INSERT INTO software (scan_id, data) VALUES (?, ?)",
                                   [(scan_id, json.dumps(s)) for s in software])
            self._conn.commit()

    def findings(self, scan_id: int) -> list[dict]:
        return [json.loads(r["data"]) for r in
                self._all("SELECT data FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,))]

    def software(self, scan_id: int) -> list[dict]:
        return [json.loads(r["data"]) for r in
                self._all("SELECT data FROM software WHERE scan_id = ? ORDER BY id", (scan_id,))]

    # progress events
    def add_event(self, scan_id: int, kind: str, data: dict) -> int:
        cur = self._exec("INSERT INTO events (scan_id, at, kind, data) VALUES (?, ?, ?, ?)",
                         (scan_id, time.time(), kind, json.dumps(data)))
        return int(cur.lastrowid)

    def events(self, scan_id: int, after: int = 0) -> list[dict]:
        rows = self._all("SELECT * FROM events WHERE scan_id = ? AND id > ? ORDER BY id", (scan_id, after))
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    # cache for vulnerability feeds
    def cache_get(self, key: str, max_age: float) -> object | None:
        row = self._one("SELECT * FROM cache WHERE key = ?", (key,))
        if row and time.time() - row["at"] < max_age:
            return json.loads(row["data"])
        return None

    def cache_put(self, key: str, value: object) -> None:
        self._exec("INSERT OR REPLACE INTO cache (key, at, data) VALUES (?, ?, ?)",
                   (key, time.time(), json.dumps(value)))
