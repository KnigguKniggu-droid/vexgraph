"""MCP server: lets any coding agent (Claude Code, Cursor, Codex...) ask the
dependency graph before it adds, upgrades or removes a package.

    python -m vexgraph.mcp_server            # stdio

It opens the store read-only by default, so an agent (or a judge's Claude Code
picking up .mcp.json) can't change the committed graph by accident. Recording
decisions needs `vexgraph mcp --write` (or VEXGRAPH_MCP_WRITE=1); without it,
record_vex_decision answers with how to turn writes on.
"""

from __future__ import annotations

import functools
import json
import os

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import queries as Q, vex
from .store import DEFAULT_STORE, Store


WRITE_ENV = "VEXGRAPH_MCP_WRITE"
READ_ONLY_HINT = ("error: recording is off. This MCP server opened the store read-only, which is the default so an agent "
                  "can't change the graph by accident. Restart it as `vexgraph mcp --write` (or set VEXGRAPH_MCP_WRITE=1) "
                  "to record decisions.")
LOCKED_HINT = ("error: writes were asked for, but another process (usually `vexgraph serve`) holds the store for writing, "
               "so it is open read-only; stop the web app or record from the UI.")
writes_requested = os.environ.get(WRITE_ENV, "").strip().lower() in ("1", "true", "yes")


def _open(write: bool) -> Store:
    if write:
        try:
            return Store(DEFAULT_STORE)
        except Exception:
            pass  # the web app holds it: read-only beside it
    return Store(DEFAULT_STORE, read_only=True)


db = _open(writes_requested)


def enable_writes() -> bool:
    """Reopen the store writable (vexgraph mcp --write). False if another process holds it."""
    global db, writes_requested
    writes_requested = True
    if not db.read_only:
        return True
    try:
        rw = Store(DEFAULT_STORE)
    except Exception:
        return False
    db.close()
    db = rw
    return True
mcp = MCPServer(
    "vexgraph",
    instructions=(
        "Dependency and vulnerability graph for scanned projects, stored in Relate. "
        "Call list_projects first. Before adding or upgrading a dependency, call why_installed and "
        "dependents; to decide what to fix, call fix_plan and vuln_paths."
    ),
)


def tool(fn):
    """Register a tool whose input errors reach the agent as a readable message. MCPServer
    hides any other exception behind "Error executing tool", so a typo'd project id would
    tell the agent nothing."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except KeyError as e:
            raise ToolError(f"not found: {e.args[0] if e.args else e}") from None
        except (ValueError, PermissionError) as e:
            raise ToolError(str(e)) from None
    return mcp.tool()(run)


def _j(x) -> str:
    return json.dumps(x, default=str)


@tool
def list_projects() -> str:
    """Scanned projects with package and vulnerability counts."""
    return _j(Q.projects(db))


@tool
def project_vulns(project: str, limit: int = 25) -> str:
    """Vulnerabilities reaching a project, most severe first, with the direct dependencies that pull each in."""
    return _j(Q.vulns(db, project)[:limit])


@tool
def vuln_paths(project: str, vuln_id: str) -> str:
    """One vulnerability's details and the dependency chains through which it reaches the project."""
    return _j(Q.vuln_paths(db, project, vuln_id))


@tool
def why_installed(project: str, package: str) -> str:
    """Shortest dependency chains explaining why a package is in the project."""
    return _j(Q.why(db, project, package))


@tool
def fix_plan(project: str) -> str:
    """Direct dependencies ranked by how many vulnerabilities they bring in (exclusive = removed by fixing that one)."""
    return _j(Q.fix_plan(db, project)[:20])


@tool
def dependents(project: str, package: str) -> str:
    """Everything in the project that depends on a package: the blast radius if it were compromised or broken by an upgrade."""
    return _j(Q.dependents(db, project, package))


@tool
def similar_vulns(text: str = "", vuln_id: str = "") -> str:
    """Vector search for advisories similar to a description or to an advisory id."""
    return _j(Q.similar(db, text or None, vuln_id or None))


@tool
def graph_schema() -> str:
    """Labels, relationship types and counts, for writing Cypher."""
    return _j(Q.schema(db))


@tool
def read_cypher(query: str) -> str:
    """Run a read-only Cypher query (Relate classifies it first; writes are refused)."""
    try:
        return _j(Q.read_cypher(db, query))
    except Exception as e:
        return f"error: {e}"


@tool
def get_reachable_vulns(project: str, limit: int = 25) -> str:
    """Vulnerabilities whose package (or a package that depends on it) is imported by the
    project's own source code, with the current VEX decision for each."""
    rows = [r for r in Q.vulns(db, project) if r["reach"] in ("used", "reachable")]
    return _j(rows[:limit])


@tool
def explain_path(project: str, vuln_id: str) -> str:
    """Everything that connects one advisory to the project: dependency chains, which source
    files import what, and the recorded VEX decisions with their evidence."""
    d = Q.vuln_paths(db, project, vuln_id)
    pkg = d["chains"][0][-1].split(":", 1)[-1].rsplit("@", 1)[0] if d["chains"] else None
    d["code_usage"] = Q.code_usage(db, project, pkg)["files"] if pkg else []
    for f in d["code_usage"]:
        f["snippets"] = f["snippets"][:1]
    return _j(d)


@tool
def get_vex_evidence(project: str, vuln_id: str) -> str:
    """Can I ignore this advisory? Returns the VEX decisions for it (status, justification,
    tier, author, evidence file:line, review state, the skeptic's arguments) and whether each is stale.
    Only a decision that is not stale, not rejected and not refuted counts."""
    return _j(vex.decisions(db, project, vuln_id))


@tool
def verify_receipts(project: str) -> str:
    """Re-check every live decision's file:line citations against the stored source.
    Use before trusting a not_affected decision someone else recorded."""
    return _j(vex.verify(db, project))


@tool
def safe_upgrade_plan(project: str) -> str:
    """Minimum version bumps that clear every advisory still open or affected."""
    return _j(vex.upgrade_plan(db, project)[:20])


@tool
def simulate_upgrade(project: str, package: str, version: str) -> str:
    """What if the project installed package@version? Applied in a Relate transaction,
    measured (cleared advisories, decisions that would go stale) and rolled back."""
    if not db.read_only:
        return _j(vex.simulate_upgrade(db, project, package, version))
    # A what-if writes inside a transaction and rolls back, which a read-only connection refuses. Open the store
    # writable just for this call (like `vexgraph simulate`); nothing is committed.
    try:
        scratch = Store(DEFAULT_STORE)
    except Exception:
        raise ToolError("simulate_upgrade needs a moment of write access (it rolls everything back), but another "
                        "process (usually `vexgraph serve`) holds the store; use the web app's Simulate tab.") from None
    try:
        return _j(vex.simulate_upgrade(scratch, project, package, version))
    finally:
        scratch.close()


@tool
def triage_funnel(project: str) -> str:
    """How many advisories each triage tier has settled and how many remain open."""
    return _j(vex.funnel(db, project))


@tool
def record_vex_decision(project: str, vuln_id: str, status: str, impact_statement: str,
                        justification: str = "", action_statement: str = "",
                        evidence_path: str = "", evidence_line: int = 0, author: str = "agent:mcp") -> str:
    """Propose an OpenVEX decision (affected, not_affected, under_investigation) in one Relate
    transaction, linked to the advisory, the assessed version and the evidence file. It is
    recorded as an agent proposal: a not_affected call does not clear CI or the OpenVEX export
    until a person approves it with `vexgraph review`."""
    if db.read_only:
        return LOCKED_HINT if writes_requested else READ_ONLY_HINT
    try:
        return _j(vex.record(db, project, vuln_id, {
            "status": status, "justification": justification or None, "impact_statement": impact_statement,
            "action_statement": action_statement, "tier": 3, "review": "proposed",
            "author": author if author.startswith("agent:") else f"agent:{author}",
            "evidence": [{"path": evidence_path, "line": evidence_line}] if evidence_path else [],
        }))
    except Exception as e:
        return f"error: {e}"


def main(write: bool = False) -> None:
    if write:
        enable_writes()
    mcp.run("stdio")


if __name__ == "__main__":
    main()
