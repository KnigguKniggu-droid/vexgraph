"""Write the UI plus pre-computed API responses to a folder (docs/ for GitHub
Pages), so the graph can be explored with nothing installed. Mirrors the URL
scheme in web/app.js: /api/a/b?k=v -> data/a/b/k-v.json."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
from pathlib import Path
from urllib.parse import quote

from . import queries as Q, vex
from .sarif import sarif
from .store import ROOT, SCHEMA, Store

WEB = ROOT / "web"
STATIC_FLAG = "window.VEXGRAPH_STATIC = true;"
VIEWPORT = '<meta name="viewport" content="width=device-width, initial-scale=1">'


def pages_csp() -> str:
    """The Pages demo holds the judge's Anthropic key in the tab: scripts only from the site (plus the one
    inline flag, by hash), network calls only to the site and api.anthropic.com."""
    flag_hash = base64.b64encode(hashlib.sha256(STATIC_FLAG.encode()).digest()).decode()
    return ("default-src 'self'; "
            f"script-src 'self' 'wasm-unsafe-eval' 'sha256-{flag_hash}'; "
            "worker-src 'self'; "
            "connect-src 'self' https://api.anthropic.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "object-src 'none'; base-uri 'none'; form-action 'self'")


def pages_html() -> str:
    html = (WEB / "index.html").read_text(encoding="utf-8").replace("/static/", "./")
    html = html.replace('<script src="./vendor/cytoscape.min.js"></script>',
                        f'<script>{STATIC_FLAG}</script>\n  <script src="./vendor/cytoscape.min.js"></script>')
    head = (VIEWPORT + "\n"
            "  <!-- Your API key lives in this tab: scripts may only come from this site, and network calls may only go to\n"
            "       this site and api.anthropic.com, so even injected markup could not send the key anywhere else. -->\n"
            f'  <meta http-equiv="Content-Security-Policy" content="{pages_csp()}">\n'
            '  <meta name="referrer" content="no-referrer">')
    if html.count(VIEWPORT) != 1 or html.count(f"<script>{STATIC_FLAG}</script>") != 1:
        raise RuntimeError("web/index.html changed shape: the Pages CSP can't be added, so refusing to export without it")
    return html.replace(VIEWPORT, head)


def _enc(v: str) -> str:
    return quote(str(v), safe="-_.!~*'()").replace("%", "_")


def _write(out: Path, api_path: str, data, params: dict | None = None) -> None:
    rel = api_path.removeprefix("/api/")
    for k, v in (params or {}).items():
        rel += f"/{k}-{_enc(v)}"
    f = out / "data" / f"{rel}.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(data, default=str), encoding="utf-8")


def _examples() -> list[str]:
    src = (WEB / "app.js").read_text(encoding="utf-8")
    block = src[src.index("const EXAMPLES = ["):src.index("function renderExamples")]
    return re.findall(r'\["[^"]+", `([^`]+)`\]', block)


def graph_dump(db: Store) -> dict:
    """The whole store as plain JSON, for Relate WASM to rebuild in the browser.
    SourceFile.text is left out to keep the download small (paths and line counts stay)."""
    nodes = []
    for r in db.run("MATCH (n) RETURN elementId(n) AS id, labels(n)[0] AS l, properties(n) AS p"):
        p = dict(r["p"])
        if r["l"] == "SourceFile":
            p.pop("text", None)
        nodes.append({"id": r["id"], "l": r["l"], "p": p})
    rels = db.run("""MATCH (a)-[r]->(b) RETURN elementId(a) AS a, labels(a)[0] AS la,
                     elementId(b) AS b, labels(b)[0] AS lb, type(r) AS t, properties(r) AS p""")
    return {"relate": "1.6.0", "schema": SCHEMA, "nodes": nodes, "rels": rels}


def export(db: Store, out_dir: str = "docs") -> dict:
    out = ROOT / out_dir if not Path(out_dir).is_absolute() else Path(out_dir)
    if (out / "data").exists():
        shutil.rmtree(out / "data")
    out.mkdir(parents=True, exist_ok=True)
    # The site opens on the landing page (index.html, also served as story.html for older links);
    # the app lives at app.html, and to-app.js forwards any app deep link from the root URL to it.
    (out / "app.html").write_text(pages_html(), encoding="utf-8")
    for name in ("app.js", "style.css", "relate-worker.js", "relate-live.js", "browser-agent.js", "tour.js", "graph3d.js", "ui.js", "flowwave.js", "hud.js", "first-look.js", "details.js"):
        shutil.copy(WEB / name, out / name)
    shutil.copytree(WEB / "vendor", out / "vendor", dirs_exist_ok=True)
    shutil.copy(WEB / "story.html", out / "story.html")
    shutil.copy(WEB / "story.html", out / "index.html")
    # the landing page and its standalone parts (data marquees, globe, flythrough)
    for name in ("to-app.js", "story.js", "vx-marquee.js", "vx-marquee.css", "vx-globe.js", "vx-globe-data.js", "vx-globe.css", "fly.js", "fly.css"):
        shutil.copy(WEB / name, out / name)
    shutil.copytree(WEB / "img", out / "img", dirs_exist_ok=True)
    (out / ".nojekyll").write_text("", encoding="utf-8")

    (out / "data").mkdir(parents=True, exist_ok=True)
    (out / "data" / "graph.json").write_text(json.dumps(graph_dump(db), default=str, separators=(",", ":")), encoding="utf-8")
    # For the in-browser agent: source text per project (fetched only when the agent reads a file)
    # and the same system prompt the server's agent uses.
    from . import agent
    src = out / "data" / "source"
    src.mkdir(parents=True, exist_ok=True)
    for p in db.run("MATCH (p:Project) RETURN p.id AS id"):
        rows = db.run("MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile) RETURN f.path AS path, f.text AS text",
                      {"pid": p["id"]})
        (src / f"{p['id']}.json").write_text(json.dumps({r["path"]: r["text"] for r in rows}, separators=(",", ":")), encoding="utf-8")
    (out / "data" / "agent").mkdir(parents=True, exist_ok=True)
    (out / "data" / "agent" / "system.json").write_text(json.dumps({"system": agent.SYSTEM, "triage": agent.TARGETED_PROMPT}), encoding="utf-8")
    files = 1
    _write(out, "/api/status", {"store": "data/graph (snapshot)", "counts": db.counts(), "agent": False, "static": True,
                                     "spotlight": vex.spotlight(db)})
    projects = Q.projects(db)
    _write(out, "/api/projects", projects)
    examples = _examples()
    for p in projects:
        pid = p["id"]
        base = f"/api/projects/{pid}"
        _write(out, base, {**Q.overview(db, pid), "funnel": vex.funnel(db, pid), "receipts": vex.verify(db, pid)})
        vulns = Q.vulns(db, pid)
        _write(out, f"{base}/vulns", vulns)
        _write(out, f"{base}/fix-plan", (plan := Q.fix_plan(db, pid)))
        _write(out, f"{base}/upgrade-plan", vex.upgrade_plan(db, pid))
        _write(out, f"{base}/graph", Q.risk_graph(db, pid))
        _write(out, f"{base}/decisions", vex.decisions(db, pid))
        _write(out, f"{base}/openvex", vex.openvex(db, pid))
        _write(out, f"{base}/sarif", sarif(db, pid))
        packages = {v["package"] for v in vulns} | {r for v in vulns for r in v["roots"]} | {x["dependency"] for x in plan}
        files += 7
        for vid in sorted({v["id"] for v in vulns}):
            _write(out, f"{base}/vulns/{vid}", Q.vuln_paths(db, pid, vid))
            _write(out, "/api/similar", Q.similar(db, None, vid), {"vid": vid})
            files += 2
        for pkg in sorted(packages):
            _write(out, f"{base}/why", Q.why(db, pid, pkg), {"package": pkg})
            _write(out, f"{base}/dependents", Q.dependents(db, pid, pkg), {"package": pkg})
            _write(out, f"{base}/usage", Q.code_usage(db, pid, pkg), {"package": pkg})
            files += 3
        for i, q in enumerate(examples):
            try:
                _write(out, f"/api/cypher/{pid}/{i}", Q.read_cypher(db, q, {"pid": pid}))
                files += 1
            except Exception:
                pass
        run = vex.last_run(db, pid, "triage")
        if run:
            _write(out, f"/api/agent/replay/{pid}", with_cypher(db, run))
    size = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    return {"out": str(out), "json_files": files, "bytes": size}


def with_cypher(db, run: dict) -> dict:
    """Attach to each recorded tool call the Cypher that tool runs on Relate, by re-running
    the read-only tools with query logging on. Results are not kept: the store has moved on
    since the run, but the queries a tool issues for the same input are the same."""
    from . import agent
    tools = {t.name: t for t in agent.build_tools(db, "export")}
    trace = []
    for step in run.get("trace", []):
        name = step["tool"]
        tool = tools.get(name) or tools.get(name.split(":", 1)[-1])
        queries: list[str] = []
        if tool is not None and name.split(":", 1)[-1] not in ("record_vex_decision", "file_objection"):
            db.log = queries
            try:
                tool.call(step.get("input") or {})
            except Exception:
                pass
            finally:
                db.log = None
        trace.append({**step, "cypher": ["\n".join(l.strip() for l in q.strip().splitlines()) for q in dict.fromkeys(queries)][:4]})
    return {**run, "trace": trace}
