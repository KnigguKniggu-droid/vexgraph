"""Thin wrapper around a Relate connection.

Relate connections are thread-affine, so every statement runs on one
dedicated worker thread. FastAPI handlers, the MCP server and the CLI all
go through this class.
"""

from __future__ import annotations

import atexit
import itertools
import os
import queue
import threading
from concurrent.futures import Future
from pathlib import Path
from typing import Any, Callable

import relate

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STORE = os.environ.get("VEXGRAPH_STORE", str(ROOT / "data" / "graph"))
EMBED_DIM = 256

SCHEMA = [
    "CREATE CONSTRAINT project_id IF NOT EXISTS FOR (p:Project) REQUIRE p.id IS UNIQUE",
    "CREATE CONSTRAINT package_key IF NOT EXISTS FOR (p:Package) REQUIRE p.key IS UNIQUE",
    "CREATE CONSTRAINT release_key IF NOT EXISTS FOR (r:Release) REQUIRE r.key IS UNIQUE",
    "CREATE CONSTRAINT vuln_id IF NOT EXISTS FOR (v:Vuln) REQUIRE v.id IS UNIQUE",
    "CREATE CONSTRAINT weakness_id IF NOT EXISTS FOR (w:Weakness) REQUIRE w.id IS UNIQUE",
    "CREATE CONSTRAINT maintainer_name IF NOT EXISTS FOR (m:Maintainer) REQUIRE m.name IS UNIQUE",
    "CREATE INDEX release_name IF NOT EXISTS FOR (r:Release) ON (r.name)",
    "CREATE CONSTRAINT source_key IF NOT EXISTS FOR (f:SourceFile) REQUIRE f.key IS UNIQUE",
    (
        "CREATE VECTOR INDEX vuln_embedding IF NOT EXISTS FOR (v:Vuln) ON (v.embedding) "
        f"OPTIONS {{indexConfig: {{`vector.dimensions`: {EMBED_DIM}, "
        "`vector.similarity_function`: 'cosine'}}"
    ),
    "CREATE FULLTEXT INDEX vuln_text IF NOT EXISTS FOR (v:Vuln) ON EACH [v.summary, v.details]",
    "CREATE FULLTEXT INDEX release_text IF NOT EXISTS FOR (r:Release) ON EACH [r.name]",
]


def _plain(value: Any) -> Any:
    """Turn Relate values into JSON-ready Python values."""
    if isinstance(value, relate.Vector):
        return list(value.values)
    if isinstance(value, (relate.Node, relate.Relationship)):
        return _plain(dict(value.properties))  # a Vuln node carries its embedding as a relate.Vector
    if isinstance(value, list):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class Store:
    def __init__(self, path: str = DEFAULT_STORE, read_only: bool = False):
        self.path = path
        self.read_only = read_only
        self._jobs: queue.Queue = queue.Queue()
        threading.Thread(target=self._worker, name="relate", daemon=True).start()
        if not read_only:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._on_thread(lambda: relate.connect(path, read_only=read_only))
        self._closed = False
        atexit.register(self.close)
        if not read_only:
            for stmt in SCHEMA:
                self.run(stmt)

    def _worker(self) -> None:
        while True:
            fn, fut = self._jobs.get()
            try:
                fut.set_result(fn())
            except BaseException as e:  # handed back to the caller
                fut.set_exception(e)

    def _on_thread(self, fn: Callable[[], Any]) -> Any:
        fut: Future = Future()
        self._jobs.put((fn, fut))
        return fut.result()

    log: list[str] | None = None  # when a list, run() appends each query (used to show an agent tool's Cypher)

    def run(self, query: str, params: dict | None = None) -> list[dict]:
        if self.log is not None:
            self.log.append(query)

        def go():
            cur = self._conn.execute(query, params or {})
            return [{k: _plain(v) for k, v in row.items()} for row in cur]

        return self._on_thread(go)

    def classify(self, query: str, params: dict | None = None) -> str:
        """Plan a statement without running it; returns 'r', 'w', 'rw' or 's'."""
        return self._on_thread(lambda: self._conn.classify(query, params or {}).query_type)

    def set_statement_timeout(self, seconds: float | None) -> None:
        """Cancel any statement that runs longer than this (None clears it); the connection stays usable."""
        def go():
            self._conn.statement_timeout = seconds
        self._on_thread(go)

    def run_bounded(self, query: str, params: dict | None, timeout: float, limit: int) -> tuple[list[dict], int]:
        """Run one statement under a time budget and convert only its first `limit` rows.

        Setting the timeout, running and clearing it happen in a single job on the
        Relate thread: as three separate jobs, a concurrent request's "clear" could
        land between this one's "set" and "run", and the runaway query would then
        hold the only connection with no budget at all. Returns (rows, total row count)."""
        if self.log is not None:
            self.log.append(query)

        def go():
            self._conn.statement_timeout = timeout
            try:
                cur = self._conn.execute(query, params or {})
            finally:
                self._conn.statement_timeout = None
            rows = [{k: _plain(v) for k, v in row.items()} for row in itertools.islice(cur, limit)]
            return rows, max(cur.rowcount, len(rows))

        return self._on_thread(go)

    def plan(self, query: str, params: dict | None = None) -> dict:
        """Relate's plan for a statement, without running it."""
        def go():
            r = self._conn.classify(query, params or {})
            return {"queryType": r.query_type, "plan": _plain(r.plan)}
        return self._on_thread(go)

    def transaction(self, statements: list[tuple[str, dict]]) -> None:
        """Run several writes atomically: all of them land, or none do."""

        def go():
            self._conn.autocommit = False
            try:
                for q, p in statements:
                    self._conn.execute(q, p)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                self._conn.autocommit = True

        self._on_thread(go)

    def simulate(self, writes: list[tuple[str, dict]], reads: list[tuple[str, dict]]) -> list[list[dict]]:
        """Apply writes inside a transaction, run reads against that state, then roll
        everything back. Used for "what if I upgraded X?" without touching the store."""

        def go():
            self._conn.autocommit = False
            try:
                for q, p in writes:
                    self._conn.execute(q, p)
                out = []
                for q, p in reads:
                    out.append([{k: _plain(v) for k, v in row.items()} for row in self._conn.execute(q, p)])
                return out
            finally:
                self._conn.rollback()
                self._conn.autocommit = True

        return self._on_thread(go)

    def counts(self) -> dict:
        rows = self.run(
            "MATCH (n) WITH labels(n)[0] AS label, count(*) AS c RETURN label, c ORDER BY label"
        )
        rels = self.run("MATCH ()-[r]->() RETURN count(r) AS c")[0]["c"]
        return {"nodes": {r["label"]: r["c"] for r in rows}, "relationships": rels}

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._on_thread(self._conn.close)
