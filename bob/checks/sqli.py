"""SQL injection, using only read-only probes.

1. Error-based: a lone quote produces a database error that the baseline
   doesn't show, while a doubled (escaped) quote doesn't.
2. Boolean-based: an always-true condition gives the original page and an
   always-false one gives a different page, twice in a row.

No probe modifies data, sleeps, or reads tables.
"""
from __future__ import annotations

import re

from . import Context, check, evidence
from .inject import baseline, send, similar, targets
from ..models import Confidence, Finding, Severity

DB_ERRORS = [
    ("MySQL", re.compile(r"SQL syntax.*?MySQL|Warning.*?\Wmysqli?_|MySQLSyntaxErrorException|"
                         r"check the manual that corresponds to your (MySQL|MariaDB)", re.I)),
    ("PostgreSQL", re.compile(r"PostgreSQL.*?ERROR|pg_query\(\)|PSQLException|"
                              r"unterminated quoted string at or near", re.I)),
    ("Microsoft SQL Server", re.compile(r"Unclosed quotation mark after the character string|"
                                        r"Microsoft OLE DB Provider for SQL Server|SqlException", re.I)),
    ("Oracle", re.compile(r"\bORA-\d{5}|quoted string not properly terminated", re.I)),
    ("SQLite", re.compile(r"sqlite3?\.OperationalError|SQLITE_ERROR|SQLite3::|"
                          r"unrecognized token: \"'", re.I)),
]


def db_error(body: str) -> str | None:
    for name, rx in DB_ERRORS:
        if rx.search(body):
            return name
    return None


def _finding(point, param, how, db, evs, confidence):
    return Finding(
        "sqli", "SQL injection", Severity.CRITICAL, "A03", point.url,
        f"The `{param}` parameter is put into a SQL query without being escaped ({how}"
        + (f", {db}" if db else "") + "). An attacker can usually read the whole database this way, "
        "and sometimes change it or run commands on the server.",
        "Use parameterized queries (prepared statements) for every query that includes user input; "
        "never build SQL by joining strings.",
        confidence, "CWE-89", parameter=param, evidence=evs, affected=[point.page])


@check("sqli", "SQL injection", "A03", active=True)
async def run(ctx: Context) -> list[Finding]:
    out = []
    for point, param in targets(ctx):
        try:
            base = await baseline(ctx, point)
        except Exception:
            continue
        if db_error(base.response_body):
            continue  # already erroring; can't tell anything apart
        original = point.params.get(param) or "1"

        # 1. error-based
        error_ev, db = [], None
        try:
            broken = await send(ctx, point, param, original + "'")
            db = db_error(broken.response_body)
            if db:
                error_ev = [evidence("A single quote causes a database error", broken)]
                fixed = await send(ctx, point, param, original + "''")
                if not db_error(fixed.response_body):
                    out.append(_finding(point, param, "error-based", db,
                                        error_ev + [evidence("An escaped quote does not", fixed)],
                                        Confidence.CONFIRMED))
                    continue
                # In a numeric context `1''` is still invalid SQL, so the
                # escaped-quote test can't confirm; the boolean test below can.
        except Exception:
            continue

        # 2. boolean-based
        numeric = original.lstrip("-").isdigit()
        pairs = ([(f"{original} AND 1=1", f"{original} AND 1=2"),
                  (f"{original} AND 7=7", f"{original} AND 7=8")] if numeric else
                 [(f"{original}' AND '1'='1", f"{original}' AND '1'='2"),
                  (f"{original}' AND 'b'='b", f"{original}' AND 'b'='c")])
        hits = []
        try:
            for true_v, false_v in pairs:
                t = await send(ctx, point, param, true_v)
                f = await send(ctx, point, param, false_v)
                if (t.status == base.status and similar(t.response_body, base.response_body)
                        and not similar(f.response_body, base.response_body)):
                    hits.append((t, f))
                else:
                    break
        except Exception:
            continue
        if len(hits) == len(pairs):
            t, f = hits[0]
            how = "error-based and boolean-based" if db else "boolean-based"
            out.append(_finding(point, param, how, db,
                                error_ev +
                                [evidence("An always-true condition returns the normal page", t),
                                 evidence("An always-false condition returns a different page", f)],
                                Confidence.CONFIRMED))
        elif db:
            out.append(_finding(point, param, "error-based", db, error_ev, Confidence.FIRM))
    return out
