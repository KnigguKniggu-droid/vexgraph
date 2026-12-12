"""Web app: JSON API over the Relate graph plus the single-page UI in /web."""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import agent, queries as Q, scan as S, vex
from .sarif import sarif as sarif_export
from .store import ROOT, Store

WEB = ROOT / "web"
db = Store()
app = FastAPI(title="Vexgraph", version="0.1.0")

# The server is meant for localhost. Any web page you open can still send requests to it, so:
# - a Host check stops DNS rebinding (an attacker's domain re-pointed at 127.0.0.1 to read the API
#   or run the agent on your ANTHROPIC_API_KEY);
# - an Origin check stops other sites from posting scans, decisions or reviews (CSRF).
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]"} | {
    h.strip().lower() for h in os.environ.get("VEXGRAPH_ALLOWED_HOSTS", "").split(",") if h.strip()}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; connect-src 'self'; "
                               "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                               "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; "
                               "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


def _hostname(netloc: str) -> str:
    """host[:port] -> host; anything else (userinfo, junk after `]`, two ports) -> "" so it is refused."""
    m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::\d{1,5})?", netloc.strip().lower())
    return m.group(1) if m else ""


def _refuse(detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, 403, headers=SECURITY_HEADERS)


@app.middleware("http")
async def local_only(request, call_next):
    host = request.headers.get("host", "")
    if _hostname(host) not in LOCAL_HOSTS:
        return _refuse("This Host is not allowed. Set VEXGRAPH_ALLOWED_HOSTS to serve it.")
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin is not None:
        try:
            origin_host = _hostname(urlsplit(origin).netloc)
        except ValueError:  # "http://[::1]evil.com" made urlsplit raise: a 500 with a traceback
            origin_host = ""
        if origin == "null" or origin_host not in LOCAL_HOSTS:
            return _refuse("Cross-site requests are refused.")
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


def _call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except KeyError as e:
        raise HTTPException(404, f"Not found: {e.args[0] if e.args else e}")
    except (ValueError, PermissionError) as e:
        raise HTTPException(400, str(e))
    except HTTPException:
        raise
    except Exception as e:  # Relate errors carry a message that says how to fix the query
        raise HTTPException(400, f"{type(e).__name__}: {e}")


@app.get("/api/status")
def status():
    path = Path(db.path)
    shown = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
    return {"store": shown, "counts": db.counts(), "agent": agent.available(), "model": agent.MODEL, "static": False,
            "spotlight": vex.spotlight(db)}


@app.get("/api/projects")
def projects():
    return Q.projects(db)


@app.get("/api/projects/{pid}")
def overview(pid: str):
    return _call(lambda: {**Q.overview(db, pid), "funnel": vex.funnel(db, pid), "receipts": vex.verify(db, pid)})


@app.get("/api/projects/{pid}/vulns")
def vulns(pid: str):
    return _call(Q.vulns, db, pid)


@app.get("/api/projects/{pid}/vulns/{vid}")
def vuln(pid: str, vid: str):
    return _call(Q.vuln_paths, db, pid, vid)


@app.get("/api/projects/{pid}/why")
def why(pid: str, package: str):
    return _call(Q.why, db, pid, package)


@app.get("/api/projects/{pid}/fix-plan")
def fix_plan(pid: str):
    return _call(Q.fix_plan, db, pid)


@app.get("/api/projects/{pid}/upgrade-plan")
def upgrade_plan(pid: str):
    return _call(vex.upgrade_plan, db, pid)


@app.get("/api/projects/{pid}/dependents")
def dependents(pid: str, package: str):
    return _call(Q.dependents, db, pid, package)


@app.get("/api/projects/{pid}/usage")
def usage(pid: str, package: str):
    return _call(Q.code_usage, db, pid, package)


@app.get("/api/projects/{pid}/graph")
def graph(pid: str):
    return _call(Q.risk_graph, db, pid)


@app.get("/api/projects/{pid}/verify")
def verify(pid: str):
    return _call(vex.verify, db, pid)


@app.get("/api/projects/{pid}/decisions")
def decisions(pid: str):
    return _call(vex.decisions, db, pid)


@app.get("/api/projects/{pid}/openvex")
def openvex(pid: str):
    doc = _call(vex.openvex, db, pid)
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="{pid}.openvex.json"'})


@app.get("/api/projects/{pid}/sarif")
def sarif(pid: str):
    doc = _call(sarif_export, db, pid)
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="{pid}.sarif"'})


@app.get("/api/projects/{pid}/simulate")
def simulate(pid: str, package: str, version: str):
    if not re.fullmatch(r"v?\d+(\.\d+){0,3}([-+.][0-9A-Za-z.-]+)?", version.strip()):
        raise HTTPException(400, "Not a version number.")
    return _call(vex.simulate_upgrade, db, pid, package, version)


@app.post("/api/projects/{pid}/rules")
def rules(pid: str):
    return _call(vex.run_rules, db, pid)


@app.get("/api/similar")
def similar(text: str = "", vid: str = ""):
    return _call(Q.similar, db, text or None, vid or None)


@app.get("/api/search")
def search(q: str):
    return _call(Q.search, db, q)


@app.get("/api/shared")
def shared():
    return Q.shared(db)


@app.get("/api/schema")
def schema():
    return Q.schema(db)


class CypherIn(BaseModel):
    query: str
    params: dict | None = None


@app.post("/api/cypher")
def cypher(body: CypherIn):
    return _call(Q.read_cypher, db, body.query, body.params)


@app.post("/api/cypher/plan")
def cypher_plan(body: CypherIn):
    return _call(db.plan, body.query, body.params)


class DecisionIn(BaseModel):
    project: str
    vuln: str
    status: str
    justification: str | None = None
    impact_statement: str = ""
    action_statement: str = ""
    evidence_path: str | None = None
    evidence_line: int | None = None


@app.post("/api/decisions")
def record_decision(body: DecisionIn):
    ev = [{"path": body.evidence_path, "line": body.evidence_line or 0}] if body.evidence_path else []
    return _call(vex.record, db, body.project, body.vuln, {
        "status": body.status, "justification": body.justification or None,
        "impact_statement": body.impact_statement, "action_statement": body.action_statement,
        "tier": "human", "confidence": "high", "author": "human", "evidence": ev,
    })


class ReviewIn(BaseModel):
    verdict: str
    reason: str = ""


@app.post("/api/decisions/{decision_id}/review")
def review_decision(decision_id: str, body: ReviewIn):
    return _call(vex.review, db, decision_id, body.verdict, body.reason, "human")


class ScanUrlIn(BaseModel):
    url: str
    name: str | None = None


def _scan_then_rules(result: dict) -> dict:
    result["rules"] = vex.run_rules(db, result["project"])
    return result


@app.post("/api/scan/url")
def scan_url(body: ScanUrlIn):
    return _call(lambda: _scan_then_rules(S.scan_url(db, body.url, body.name)))


@app.post("/api/scan/upload")
async def scan_upload(file: UploadFile = File(...), name: str = Form(...)):
    text = (await file.read()).decode("utf-8", errors="replace")
    return _call(lambda: _scan_then_rules(S.scan_text(db, text, file.filename or "", name, f"upload:{file.filename}")))


class AskIn(BaseModel):
    question: str
    project: str | None = None
    history: list[dict] | None = None


def _replay_or_fail(pid: str | None, kind: str, question: str | None):
    run = vex.last_run(db, pid, kind, question) or (vex.last_run(db, pid, kind) if kind == "triage" else None)
    if run:
        return run
    raise HTTPException(400, "No Anthropic credentials, and no recorded run to replay for this question. "
                             "Set ANTHROPIC_API_KEY (or run `ant auth login`) and restart to run the agent live.")


@app.post("/api/agent/ask")
def ask(body: AskIn):
    if not agent.available():
        return _replay_or_fail(body.project, "ask", body.question)
    result = _call(agent.ask, db, body.question, body.history, body.project)
    vex.save_run(db, body.project, "ask", body.question, result)
    return result


class TriageAgentIn(BaseModel):
    project: str
    n: int = 8


@app.post("/api/agent/triage")
def agent_triage(body: TriageAgentIn):
    if not agent.available():
        return _replay_or_fail(body.project, "triage", None)
    result = _call(agent.triage_project, db, body.project, body.n)
    vex.save_run(db, body.project, "triage", f"Auto-triage {body.project}", result)
    return result


@app.get("/api/agent/runs")
def agent_runs(project: str | None = None):
    return db.run(
        """MATCH (a:AgentRun) OPTIONAL MATCH (a)-[:ABOUT]->(p:Project)
        WITH a, p WHERE $pid IS NULL OR p.id = $pid
        RETURN a.kind AS kind, a.question AS question, a.model AS model, a.at AS at ORDER BY at DESC LIMIT 20""",
        {"pid": project},
    )


# The landing page links to app.html (the Pages layout); locally that resolves under /static, so serve the app there too.
@app.get("/static/app.html")
@app.get("/app.html")
def app_page():
    return FileResponse(WEB / "index.html")


app.mount("/static", StaticFiles(directory=WEB), name="static")


@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


def main() -> None:
    import uvicorn

    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")))


if __name__ == "__main__":
    main()
