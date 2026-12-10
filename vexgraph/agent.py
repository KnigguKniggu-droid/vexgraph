"""The Vexgraph agent: Claude with graph tools over the Relate store.

Needs your own Anthropic key (ANTHROPIC_API_KEY, or `ant auth login`).
Model: claude-sonnet-5-5 by default; set VEXGRAPH_MODEL to change it.
Every tool call and its result are returned as a trace, so the UI can
show exactly which graph questions the agent asked.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from . import queries as Q, vex
from .store import Store

MODEL = os.environ.get("VEXGRAPH_MODEL", "claude-sonnet-5-5")

# USD per million tokens: input, output, cache read, 5-minute cache write.
PRICES = {"claude-opus-5-5": (4.0, 20.0, 0.20, 5.0), "claude-sonnet-5-5": (2.0, 10.0, 0.10, 2.5)}
USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")


def _add_usage(total: dict, message) -> None:
    u = getattr(message, "usage", None)
    for k in USAGE_KEYS:
        total[k] = total.get(k, 0) + (getattr(u, k, 0) or 0)


def cost_usd(usage: dict, model: str = MODEL) -> float | None:
    p = PRICES.get(model)
    if not p:
        return None
    return round(sum(usage.get(k, 0) * rate for k, rate in zip(USAGE_KEYS, p)) / 1e6, 2)

SYSTEM = """You are Vexgraph, a dependency-security analyst. You decide whether known
vulnerabilities actually affect a project, using a Relate graph that links the project's
own source files, the packages they import, the full dependency tree and the advisories.

Ground every claim in a tool result: name advisory IDs, the dependency chain
(project -> direct dependency -> ... -> vulnerable package) and, where it matters, the
source file and line. Prefer the specific tools; use read_cypher only for what they cannot answer.

When you triage a vulnerability:
1. vuln_paths shows how it gets in and whether our code imports it (reachability).
2. code_usage / find_usages / read_source show what our code does with the package. Look
   for the functions or inputs the advisory names.
3. prior_decisions shows decisions on this and similar advisories; re-verify, never copy blindly.
   A decision with review 'rejected' (by a person) or 'refuted' (by the skeptic) was overturned:
   read its review_reason and the arguments, and do not repeat that mistake.
4. record_vex_decision with an OpenVEX status:
   - affected: our code can reach the vulnerable behaviour. Give an action_statement (the fix).
   - not_affected: give a justification (vulnerable_code_not_present,
     vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary,
     inline_mitigations_already_exist, component_not_present) and say why in impact_statement.
   - under_investigation: evidence is inconclusive; say what would settle it.
   Attach evidence (file and line) whenever your reasoning rests on code.
Be honest about uncertainty: a package your code does not import directly can still be
reached through a package that does. Keep the final answer short: the conclusion first,
then the evidence."""

PROMPT_HASH = hashlib.sha256(SYSTEM.encode()).hexdigest()[:16]


def _dump(x: Any, limit: int = 6000) -> str:
    s = json.dumps(x, default=str)
    return s if len(s) <= limit else s[:limit] + ' ..."(truncated)"'


def build_tools(db: Store, author: str):
    from anthropic import beta_tool
    shown: dict[str, dict[str, float]] = {}  # vuln -> prior decision id -> similarity, for INFORMED_BY

    @beta_tool
    def list_projects() -> str:
        """List scanned projects with package and vulnerability counts."""
        return _dump(Q.projects(db))

    @beta_tool
    def project_vulns(project: str, min_severity: str = "low", limit: int = 25) -> str:
        """Vulnerabilities reaching a project, most severe first, with the direct dependencies that pull each one in.

        Args:
            project: Project id, e.g. 'juice-shop'.
            min_severity: One of low, moderate, high, critical.
            limit: Maximum rows.
        """
        floor = Q.SEV_RANK.get(min_severity, 0)
        rows = [r for r in Q.vulns(db, project) if Q.SEV_RANK.get(r["severity"] or "unknown", 0) >= floor]
        return _dump(rows[:limit])

    @beta_tool
    def vuln_paths(project: str, vuln_id: str) -> str:
        """Details of one vulnerability and the dependency chains through which it reaches the project.

        Args:
            project: Project id.
            vuln_id: Advisory id, e.g. 'GHSA-xxxx-xxxx-xxxx'.
        """
        return _dump(Q.vuln_paths(db, project, vuln_id))

    @beta_tool
    def why_installed(project: str, package: str) -> str:
        """Shortest dependency chains explaining why a package is installed in a project.

        Args:
            project: Project id.
            package: Package name, e.g. 'lodash'.
        """
        return _dump(Q.why(db, project, package))

    @beta_tool
    def fix_plan(project: str) -> str:
        """Direct dependencies ranked by how many vulnerabilities they pull in; 'exclusive' ones disappear if that dependency is upgraded or removed.

        Args:
            project: Project id.
        """
        return _dump(Q.fix_plan(db, project)[:20])

    @beta_tool
    def dependents(project: str, package: str) -> str:
        """Supply-chain blast radius: everything in the project that depends on a package, if that package were compromised.

        Args:
            project: Project id.
            package: Package name.
        """
        return _dump(Q.dependents(db, project, package))

    @beta_tool
    def similar_vulns(text: str = "", vuln_id: str = "") -> str:
        """Vector search for advisories similar to a description or to an existing advisory, with the projects they affect.

        Args:
            text: Free-text description of a weakness.
            vuln_id: Or an advisory id to find look-alikes of.
        """
        return _dump(Q.similar(db, text or None, vuln_id or None))

    @beta_tool
    def shared_vulns() -> str:
        """Vulnerabilities present in more than one scanned project."""
        return _dump(Q.shared(db)[:30])

    @beta_tool
    def graph_schema() -> str:
        """Node labels, relationship types and counts in the graph, for writing Cypher."""
        return _dump(Q.schema(db))

    @beta_tool
    def read_cypher(query: str) -> str:
        """Run a read-only Cypher query against the Relate graph. Writes are refused.

        Args:
            query: A Cypher query. Use LIMIT.
        """
        try:
            return _dump(Q.read_cypher(db, query))
        except Exception as e:  # the error text tells the model how to fix the query
            return f"error: {e}"

    @beta_tool
    def open_vulns(project: str, limit: int = 15) -> str:
        """Vulnerabilities still open: no decision yet, or only a tier-2 symbol pre-screen (a hint to verify). Most reachable and severe first.

        Args:
            project: Project id.
            limit: Maximum rows.
        """
        rows = [r for r in Q.vulns(db, project) if not r["vex"] or r["vex"]["tier"] == "2"]
        seen, out = set(), []
        for r in rows:
            if r["id"] not in seen:
                seen.add(r["id"])
                out.append(r)
        return _dump(out[:limit])

    @beta_tool
    def code_usage(project: str, package: str) -> str:
        """Where the project's own source imports a package, which members it uses, with code around each import.

        Args:
            project: Project id.
            package: Package name as installed, e.g. 'pyyaml' or 'jsonwebtoken'.
        """
        return _dump(Q.code_usage(db, project, package))

    @beta_tool
    def find_usages(project: str, symbol: str) -> str:
        """Search the project's stored source for an identifier, e.g. a function named in an advisory.

        Args:
            project: Project id.
            symbol: Text to search for, e.g. 'yaml.load' or 'verify('.
        """
        return _dump(Q.find_usages(db, project, symbol))

    @beta_tool
    def read_source(project: str, path: str, start: int = 1, end: int = 120) -> str:
        """Read lines of one of the project's source files.

        Args:
            project: Project id.
            path: File path as shown by code_usage.
            start: First line.
            end: Last line.
        """
        return _dump(Q.read_source(db, project, path, start, end))

    @beta_tool
    def prior_decisions(vuln_id: str) -> str:
        """VEX decisions already recorded on similar advisories (vector search, same CWE first).

        Args:
            vuln_id: Advisory id.
        """
        rows = vex.prior_decisions(db, vuln_id)
        shown.setdefault(vuln_id, {}).update({r["decision"]: r["score"] for r in rows})
        return _dump(rows)

    @beta_tool
    def upgrade_plan(project: str) -> str:
        """Minimum version bumps that clear every advisory still open or affected.

        Args:
            project: Project id.
        """
        return _dump(vex.upgrade_plan(db, project)[:20])

    @beta_tool
    def record_vex_decision(project: str, vuln_id: str, status: str, impact_statement: str,
                            justification: str = "", action_statement: str = "",
                            evidence_path: str = "", evidence_line: int = 0) -> str:
        """Record a VEX decision in the graph (one transaction), linked to the vuln, the assessed version and the evidence file.

        Args:
            project: Project id.
            vuln_id: Advisory id.
            status: affected, not_affected or under_investigation.
            impact_statement: One or two sentences: why.
            justification: Required for not_affected (OpenVEX justification).
            action_statement: Required for affected: what to do.
            evidence_path: Source file the decision rests on, if any.
            evidence_line: Line in that file.
        """
        try:
            d = vex.record(db, project, vuln_id, {
                "status": status, "justification": justification or None,
                "impact_statement": impact_statement, "action_statement": action_statement,
                "tier": 3, "confidence": "medium", "author": author, "model": MODEL,
                "prompt_hash": PROMPT_HASH, "review": "proposed",
                "evidence": [{"path": evidence_path, "line": evidence_line}] if evidence_path else [],
                "informed_by": [{"decision": k, "score": v} for k, v in shown.get(vuln_id, {}).items()],
            })
            return _dump(d)
        except Exception as e:
            return f"error: {e}"

    return [list_projects, project_vulns, open_vulns, vuln_paths, why_installed, code_usage, find_usages,
            read_source, prior_decisions, upgrade_plan, dependents, similar_vulns, shared_vulns,
            graph_schema, read_cypher, record_vex_decision]


def available() -> bool:
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return True
    return (Path.home() / ".config" / "anthropic").exists()


def ask(db: Store, question: str, history: list[dict] | None = None, project: str | None = None,
        max_iterations: int = 12) -> dict:
    import anthropic

    client = anthropic.Anthropic()
    context = f"\n\nThe user is looking at project '{project}'." if project else ""
    messages = list(history or []) + [{"role": "user", "content": question}]
    runner = client.beta.messages.tool_runner(
        model=MODEL,
        max_tokens=16000,
        system=SYSTEM + context,
        tools=build_tools(db, author=f"agent:{MODEL}"),
        messages=messages,
        max_iterations=max_iterations,
        output_config={"effort": "medium"},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        cache_control={"type": "ephemeral"},
    )
    trace: list[dict] = []
    final = None
    usage: dict = {}
    for message in runner:
        final = message
        _add_usage(usage, message)
        for block in message.content:
            if block.type == "tool_use":
                trace.append({"tool": block.name, "input": block.input})
    if final is None:
        return {"answer": "", "trace": trace, "usage": usage}
    if final.stop_reason == "refusal":
        return {"answer": "The model declined this request.", "trace": trace, "usage": usage}
    text = "".join(b.text for b in final.content if b.type == "text")
    return {"answer": text, "trace": trace, "model": final.model, "usage": usage}


TRIAGE_PROMPT = """Triage project '{project}'. The deterministic rules have already cleared what they
safely can. Take the open vulnerabilities (open_vulns), at most {n}, most reachable and severe
first. For each: check how it reaches the project and what our code does with the package, then
record a VEX decision with evidence. Finish with a short summary: how many are affected, what to
fix first, and the single upgrade that removes the most real risk."""

TARGETED_PROMPT = """Triage project '{project}'. The deterministic rules have already cleared what they
safely can. Decide each of these open advisories, one VEX decision per advisory, with evidence:
{ids}
For each: check how it reaches the project and what our code does with the package. Mark
not_affected only when you can cite why the vulnerable code cannot be reached; when unsure,
use under_investigation. Finish with a short summary: how many are affected and what to fix first."""

LEARN_NOTE = """
A person has just approved or rejected agent decisions on advisories like these. For each
advisory, call prior_decisions first, read every review and review_reason, and do not repeat a
rejected call."""


def _run(db: Store, system: str, prompt: str, tools: list, max_iterations: int) -> dict:
    import anthropic

    runner = anthropic.Anthropic().beta.messages.tool_runner(
        model=MODEL, max_tokens=16000, system=system, tools=tools,
        messages=[{"role": "user", "content": prompt}], max_iterations=max_iterations,
        output_config={"effort": "medium"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        cache_control={"type": "ephemeral"},
    )
    trace, final, usage = [], None, {}
    for message in runner:
        final = message
        _add_usage(usage, message)
        trace += [{"tool": b.name, "input": b.input} for b in message.content if b.type == "tool_use"]
    text = "".join(b.text for b in final.content if b.type == "text") if final else ""
    return {"answer": text, "trace": trace, "usage": usage}


SKEPTIC_SYSTEM = """You are the skeptic on a dependency-security review. Another analyst concluded
that a known vulnerability does NOT affect this project. Assume they are wrong. Using the
graph tools, look for a path that disproves them: a caller of the vulnerable function, a
framework or middleware that invokes the package for us, untrusted input reaching it, a
config file that loads it by name, or a second chain that brings in the vulnerable version.

Then call file_objection exactly once:
- sustained=true only if you found concrete evidence, and cite the file and line.
- sustained=false if the not_affected conclusion survives your search; say what you checked.
Do not object on speculation: an objection without a real citation is wasted reviewer time."""


def skeptic_review(db: Store, project: str, decision: dict) -> dict:
    """A second agent argues against one not_affected proposal. Both sides land
    as Argument nodes; a sustained objection reopens the advisory."""
    from anthropic import beta_tool

    filed: list[dict] = []
    ev = (decision.get("evidence") or [{}])[0]
    vex.argue(db, project, decision["id"], "defender", decision.get("impact_statement") or "", True,
              ev.get("path"), ev.get("line") or 0)

    @beta_tool
    def file_objection(sustained: bool, claim: str, evidence_path: str = "", evidence_line: int = 0) -> str:
        """Record your verdict on the not_affected decision. Call once.

        Args:
            sustained: True if you found concrete evidence that the project IS affected.
            claim: One or two sentences: what you found, or what you checked.
            evidence_path: Source file that shows it (required when sustained).
            evidence_line: Line in that file.
        """
        if filed:
            return "error: already filed"
        r = vex.argue(db, project, decision["id"], "skeptic", claim, sustained and bool(evidence_path),
                      evidence_path or None, evidence_line)
        filed.append(r)
        return _dump(r)

    read_only = {"vuln_paths", "why_installed", "code_usage", "find_usages", "read_source", "dependents",
                 "graph_schema", "read_cypher"}
    tools = [t for t in build_tools(db, author="skeptic") if t.name in read_only] + [file_objection]
    prompt = (f"Project '{project}', advisory {decision['vuln']}. The analyst recorded not_affected "
              f"({decision.get('justification')}): {decision.get('impact_statement')} "
              f"Evidence: {decision.get('evidence') or 'none'}. Try to disprove it.")
    out = _run(db, SKEPTIC_SYSTEM, prompt, tools, max_iterations=15)
    out["verdict"] = filed[0] if filed else None
    return out


def triage_project(db: Store, project: str, n: int = 8, skeptic: bool = True,
                   vulns: list[str] | None = None, learn: bool = False) -> dict:
    """Tier 3, then the skeptic on every new not_affected proposal. With vulns,
    the agent decides exactly those advisories instead of picking n itself."""
    started = vex._now()
    if vulns:
        prompt = TARGETED_PROMPT.format(project=project, ids="\n".join(f"- {v}" for v in vulns))
        if learn:
            prompt += LEARN_NOTE
        result = ask(db, prompt, project=project, max_iterations=max(40, 6 * len(vulns)))
    else:
        result = ask(db, TRIAGE_PROMPT.format(project=project, n=n), project=project, max_iterations=40)
    usage = dict(result.get("usage") or {})
    if skeptic:
        fresh = [d for d in vex.decisions(db, project)
                 if d["tier"] == "3" and d["status"] == "not_affected" and d["review"] == "proposed"
                 and d["created_at"] >= started and not d["arguments"]]
        result["skeptic"] = []
        for d in fresh:
            r = skeptic_review(db, project, d)
            for k, v in (r.get("usage") or {}).items():
                usage[k] = usage.get(k, 0) + v
            result["skeptic"].append({"vuln": d["vuln"], "verdict": r["verdict"], "trace": r["trace"]})
            result["trace"] += [{"tool": "skeptic:" + t["tool"], "input": t["input"]} for t in r["trace"]]
    result["usage"] = usage
    result["cost_usd"] = cost_usd(usage)
    return result
