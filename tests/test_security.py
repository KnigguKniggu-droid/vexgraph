"""Security guards: local-only server, safe cloning, read-only Cypher with a time budget."""

import importlib
import sys

import pytest

from vexgraph import queries as Q
from vexgraph import scan
from vexgraph.store import Store


@pytest.fixture()
def client(monkeypatch):
    from fastapi.testclient import TestClient

    import vexgraph.store
    monkeypatch.setattr(vexgraph.store, "Store", lambda *a, **k: None)  # no store needed to test the guards
    sys.modules.pop("vexgraph.server", None)
    server = importlib.import_module("vexgraph.server")
    yield TestClient(server.app, base_url="http://127.0.0.1:8000")
    sys.modules.pop("vexgraph.server", None)


def test_dns_rebinding_host_is_refused(client):
    r = client.get("/api/projects", headers={"host": "attacker.example:8000"})
    assert r.status_code == 403


@pytest.mark.parametrize("host", ["[::1]evil.com", "[::1].evil.com", "127.0.0.1:8000@evil.com", "localhost:80:evil", ""])
def test_odd_host_headers_are_refused_with_security_headers(client, host):
    r = client.get("/api/projects", headers={"host": host})
    assert r.status_code == 403 and "content-security-policy" in r.headers and "evil" not in r.text


@pytest.mark.parametrize("origin", ["http://[::1]evil.com", "http://127.0.0.1:8000@evil.com", "http://[zz"])
def test_odd_origins_are_refused_not_500(client, origin):
    assert client.post("/api/projects/x/rules", headers={"origin": origin}).status_code == 403


def test_cross_site_post_is_refused(client):
    for origin in ("https://attacker.example", "null"):
        r = client.post("/api/cypher", json={"query": "RETURN 1"}, headers={"origin": origin})
        assert r.status_code == 403, origin


def test_same_origin_post_passes_the_guard(client):
    r = client.post("/api/cypher", json={"query": "RETURN 1"}, headers={"origin": "http://localhost:8000"})
    assert r.status_code != 403


def test_pages_carry_security_headers(client):
    r = client.get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("url", [
    "https://github.com/owner/repo --upload-pack=touch /tmp/x",
    "https://github.com/owner/repo/../../other",
    "https://user:pass@github.com/owner/repo",
    "ext::sh -c touch% /tmp/x",
    "file:///etc",
    "https://github.com.evil.example/owner/repo",
    "https://github.com/-oops/repo",
])
def test_clone_refuses_anything_but_a_plain_repo_url(url, monkeypatch):
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: pytest.fail("git must not run"))
    with pytest.raises(ValueError):
        scan.clone(url)


def test_clone_runs_git_on_a_rebuilt_url(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(scan, "REPOS", tmp_path)
    monkeypatch.setattr(scan.subprocess, "run", lambda args, **k: calls.append((args, k)))
    scan.clone("http://github.com/Owner/my.repo.git/")
    args, kw = calls[0]
    assert args[args.index("--") + 1] == "https://github.com/Owner/my.repo.git"
    assert "core.symlinks=false" in args and kw["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_read_cypher_refuses_writes_and_file_reads(tmp_path):
    db = Store(str(tmp_path / "g"))
    try:
        for q in ["CREATE (:X)", "MATCH (n) DETACH DELETE n", "LOAD CSV FROM 'file:///etc/passwd' AS r RETURN r",
                  "MATCH (n) CALL { WITH n SET n.x = 1 } RETURN n", "DROP INDEX vuln_embedding IF EXISTS"]:
            with pytest.raises(PermissionError):
                Q.read_cypher(db, q)
    finally:
        db.close()


def test_runaway_read_query_is_cancelled(tmp_path, monkeypatch):
    db = Store(str(tmp_path / "g"))
    try:
        db.run("UNWIND range(1, 3000) AS i CREATE (:N {i: i})")
        monkeypatch.setattr(Q, "READ_TIMEOUT_S", 1)
        with pytest.raises(Exception, match="timed out"):
            Q.read_cypher(db, "MATCH (a:N), (b:N), (c:N) RETURN count(*) AS n")
        assert Q.read_cypher(db, "MATCH (n:N) RETURN count(n) AS n")["rows"] == [{"n": 3000}]
    finally:
        db.close()


def test_runaway_query_keeps_its_budget_under_concurrent_requests(tmp_path, monkeypatch):
    """Set-timeout, run and clear-timeout used to be three jobs on the Relate thread, so another request's
    clear could slip in between and the runaway query ran unbounded (Dec 11 stress test: >180 s on a 1 s budget)."""
    import threading
    import time

    db = Store(str(tmp_path / "g"))
    stop = threading.Event()
    threads = []
    try:
        db.run("UNWIND range(1, 3000) AS i CREATE (:N {i: i})")
        monkeypatch.setattr(Q, "READ_TIMEOUT_S", 1)

        def noise():
            while not stop.is_set():
                Q.read_cypher(db, "RETURN 1 AS x")

        threads = [threading.Thread(target=noise, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        for _ in range(3):
            started = time.monotonic()
            with pytest.raises(Exception, match="timed out"):
                Q.read_cypher(db, "MATCH (a:N), (b:N), (c:N) RETURN count(*) AS n")
            assert time.monotonic() - started < 10
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=20)
        db.close()


def test_huge_results_are_counted_not_converted(tmp_path):
    db = Store(str(tmp_path / "g"))
    try:
        out = Q.read_cypher(db, "UNWIND range(1, 500000) AS x RETURN x")
        assert out["count"] == 500000 and out["truncated"] and len(out["rows"]) == 200
        assert out["rows"][0] == {"x": 1}
        assert Q.read_cypher(db, "RETURN 1 AS x") == {"rows": [{"x": 1}], "truncated": False, "count": 1}
    finally:
        db.close()


def test_pages_page_keeps_its_csp():
    """`vexgraph export-static` rebuilds docs/index.html from web/index.html: the key-protecting CSP must survive."""
    import base64
    import hashlib
    import re

    from vexgraph.static_export import pages_html
    from vexgraph.store import ROOT

    html = pages_html()
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert "connect-src 'self' https://api.anthropic.com;" in csp and "script-src 'self'" in csp
    assert '<meta name="referrer" content="no-referrer">' in html
    for inline in re.findall(r"<script>(.*?)</script>", html, re.S):  # every inline script is allowed by hash
        assert f"'sha256-{base64.b64encode(hashlib.sha256(inline.encode()).digest()).decode()}'" in csp
    assert (ROOT / "docs" / "index.html").read_text(encoding="utf-8") == html, "docs/index.html is stale: run `vexgraph export-static`"
