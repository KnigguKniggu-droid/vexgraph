"""Every question Vexgraph answers, as Cypher against the Relate graph.

Dependency graphs are full of diamonds (many packages share the same
helpers), so the number of distinct paths between two releases grows
exponentially with depth. A plain variable-length match enumerates every
one of them: on a dense 12-level lockfile that took 48 s for one "why".
So reachability uses Relate's path selectors instead, which search
breadth-first and stop:
  - "is X upstream of Y?"  ->  ANY SHORTEST (x)-[:DEPENDS_ON {project}]->{0,12}(y)
  - "show me chains"       ->  SHORTEST k (proj)-[:DEPENDS_ON {project}]->{1,13}(r)
Each DEPENDS_ON edge carries `project`, because npm can resolve the same
release's dependencies differently in different projects.
"""

from __future__ import annotations

import re

from .embed import embed
from .store import Store

MAX_DEPTH = 12
# Lockfiles contain cycles (es-abstract <-> its polyfills, babel-traverse <->
# babel-types). Variable-length matches never reuse an edge but may revisit a
# node, so chain-returning queries keep only simple paths.
SIMPLE = "all(n IN nodes(p) WHERE single(m IN nodes(p) WHERE m = n))"
# Which direct dependencies pull release `r` in: one breadth-first search per
# direct dependency, never a path enumeration. Leaves `root` NULL-safe via CASE.
ROOTS_OF_R = f"""OPTIONAL MATCH (proj)-[:DEPENDS_ON]->(root:Release)
        OPTIONAL MATCH rp = ANY SHORTEST (root)-[:DEPENDS_ON {{project: $pid}}]->{{0,{MAX_DEPTH}}}(r)"""
ROOT_NAME = "CASE WHEN rp IS NULL THEN NULL ELSE root.name END"
SEV_RANK = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1, "unknown": 0}


def _project(db: Store, pid: str) -> None:
    """Unknown project ids are an error, not an empty answer: an agent that typos
    the id must not conclude the project has no vulnerabilities."""
    if not db.run("MATCH (p:Project {id: $pid}) RETURN p.id AS id", {"pid": pid}):
        raise KeyError(f"no project '{pid}'; list_projects shows the ids")


def _installed(db: Store, pid: str, package: str) -> None:
    """A package name the project doesn't install is an error, not an empty answer."""
    _project(db, pid)
    if not db.run("MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release) WHERE toLower(r.name) = toLower($name) RETURN r.key LIMIT 1",
                  {"pid": pid, "name": package}):
        raise KeyError(f"{package} is not installed in {pid}")


def _sev_sort(rows: list[dict], key: str = "severity") -> list[dict]:
    return sorted(rows, key=lambda r: (-SEV_RANK.get(r.get(key) or "unknown", 0), -(r.get("score") or 0)))


def projects(db: Store) -> list[dict]:
    rows = db.run(
        """MATCH (p:Project)
        OPTIONAL MATCH (p)-[i:INCLUDES]->(r:Release)
        WITH p, count(r) AS releases
        OPTIONAL MATCH (p)-[:DEPENDS_ON]->(d:Release)
        WITH p, releases, count(d) AS direct
        OPTIONAL MATCH (p)-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)
        WITH p, releases, direct, collect(DISTINCT v) AS vs
        RETURN p.id AS id, p.name AS name, p.ecosystem AS ecosystem, p.source AS source,
               p.scanned_at AS scanned_at, releases, direct, size(vs) AS vulns,
               size([v IN vs WHERE v.severity IN ['critical','high']]) AS severe
        ORDER BY name"""
    )
    return rows


def overview(db: Store, pid: str) -> dict:
    base = next((p for p in projects(db) if p["id"] == pid), None)
    if base is None:
        raise KeyError(f"no project '{pid}'; list_projects shows the ids")
    sev = db.run(
        """MATCH (:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)
        WITH DISTINCT v RETURN v.severity AS severity, count(*) AS n""",
        {"pid": pid},
    )
    cwes = db.run(
        """MATCH (:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)-[:CLASSIFIED_AS]->(w:Weakness)
        RETURN w.id AS cwe, count(DISTINCT v) AS n ORDER BY n DESC LIMIT 6""",
        {"pid": pid},
    )
    dev = db.run(
        """MATCH (:Project {id: $pid})-[i:INCLUDES]->(r:Release)
        RETURN sum(CASE WHEN i.dev THEN 1 ELSE 0 END) AS dev,
               sum(CASE WHEN i.inferred THEN 1 ELSE 0 END) AS inferred""",
        {"pid": pid},
    )[0]
    return {**base, "by_severity": {r["severity"]: r["n"] for r in sev}, "top_weaknesses": cwes, **dev}


def vulns(db: Store, pid: str) -> list[dict]:
    """Every vulnerability that reaches the project, with how deep it sits and
    which direct dependencies pull it in."""
    _project(db, pid)
    rows = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[i:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        {ROOTS_OF_R}
        WITH v, r, i, collect(DISTINCT {ROOT_NAME}) AS roots
        OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w:Weakness)
        WITH v, r, i, roots, collect(DISTINCT w.id) AS cwes
        RETURN v.id AS id, v.summary AS summary, v.severity AS severity, v.score AS score,
               v.url AS url, v.fixed_in AS fixed_in, r.key AS release, r.name AS package,
               r.version AS version, i.dev AS dev, roots, size(roots) AS root_count, cwes""",
        {"pid": pid},
    )
    from . import vex

    reach = reachability(db, pid)
    cur = vex.current(db, pid)
    for r in rows:
        info = reach.get(r["id"], {"level": "unreferenced", "direct_files": [], "via": [], "symbol_hits": []})
        r["reach"] = info["level"]
        r["symbol_hits"] = info["symbol_hits"]
        d = cur.get(r["id"])
        r["vex"] = {"status": d["status"], "tier": d["tier"], "author": d["author"]} if d else None
    return sorted(_sev_sort(rows), key=lambda r: -REACH_ORDER[r["reach"]])


def vuln_paths(db: Store, pid: str, vid: str, limit: int = 12) -> dict:
    """The dependency chains by which one vulnerability reaches the project."""
    info = db.run(
        """MATCH (v:Vuln {id: $vid}) OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w:Weakness)
        RETURN v.id AS id, v.summary AS summary, v.details AS details, v.severity AS severity,
               v.score AS score, v.url AS url, v.aliases AS aliases, v.fixed_in AS fixed_in,
               v.affected_range AS affected_range, v.source AS source, collect(w.id) AS cwes""",
        {"vid": vid},
    )
    if not info:
        raise KeyError(f"no advisory '{vid}' in the graph")
    _project(db, pid)
    chains = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(:Vuln {{id: $vid}})
        MATCH p = SHORTEST $limit (proj)-[:DEPENDS_ON {{project: $pid}}]->{{1,{MAX_DEPTH + 1}}}(r)
        WHERE {SIMPLE}
        WITH p ORDER BY length(p) LIMIT $limit
        RETURN [n IN nodes(p) | coalesce(n.key, n.id)] AS chain""",
        {"pid": pid, "vid": vid, "limit": max(1, int(limit))},
    )
    from . import vex

    reach = reachability(db, pid).get(vid)
    return {**info[0], "project": pid, "chains": [c["chain"] for c in chains],
            "decisions": vex.decisions(db, pid, vid), "reachability": reach}


def why(db: Store, pid: str, package: str, limit: int = 10) -> dict:
    """Why is this package installed? Shortest chains from the project to it."""
    _installed(db, pid, package)
    chains = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)
        WHERE toLower(r.name) = toLower($name)
        MATCH p = SHORTEST $limit (proj)-[:DEPENDS_ON {{project: $pid}}]->{{1,{MAX_DEPTH + 1}}}(r)
        WHERE {SIMPLE}
        WITH p ORDER BY length(p) LIMIT $limit
        RETURN [n IN nodes(p) | coalesce(n.key, n.id)] AS chain""",
        {"pid": pid, "name": package, "limit": max(1, int(limit))},
    )
    return {"project": pid, "package": package, "chains": [c["chain"] for c in chains][:max(0, int(limit))]}


def fix_plan(db: Store, pid: str) -> list[dict]:
    """Rank direct dependencies by how many vulnerabilities come in through them.
    `exclusive` counts the ones that come in *only* through that dependency, so
    upgrading or replacing it removes them outright."""
    _project(db, pid)
    rows = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        MATCH (proj)-[:DEPENDS_ON]->(root:Release)
        MATCH rp = ANY SHORTEST (root)-[:DEPENDS_ON {{project: $pid}}]->{{0,{MAX_DEPTH}}}(r)
        WITH v, collect(DISTINCT root) AS roots
        UNWIND roots AS root
        WITH root, v, size(roots) = 1 AS only
        RETURN root.name AS dependency, root.version AS version, count(DISTINCT v) AS vulns,
               sum(CASE WHEN only THEN 1 ELSE 0 END) AS exclusive,
               size([s IN collect(v.severity) WHERE s IN ['critical','high']]) AS severe
        ORDER BY exclusive DESC, vulns DESC""",
        {"pid": pid},
    )
    return rows


def dependents(db: Store, pid: str, package: str) -> dict:
    """Supply-chain blast radius: if this package were compromised, what in the
    project depends on it, directly or transitively?"""
    _installed(db, pid, package)
    rows = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release) WHERE toLower(r.name) = toLower($name)
        OPTIONAL MATCH xp = ANY SHORTEST (x:Release)-[:DEPENDS_ON {{project: $pid}}]->{{1,{MAX_DEPTH}}}(r)
        WITH proj, r, [y IN collect(DISTINCT x) WHERE y <> r] AS xs
        OPTIONAL MATCH (proj)-[:DEPENDS_ON]->(d:Release) WHERE d IN xs OR d = r
        RETURN r.key AS release, size(xs) AS transitive_dependents,
               collect(DISTINCT d.name) AS direct_dependencies_affected""",
        {"pid": pid, "name": package},
    )
    return {"project": pid, "package": package, "releases": rows}


def maintainers(db: Store, pid: str, limit: int = 15) -> list[dict]:
    """People whose packages the project trusts most: a takeover of one account
    reaches this many releases and direct dependencies."""
    _project(db, pid)
    return db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:DEPENDS_ON]->(root:Release)
        MATCH rp = ANY SHORTEST (root)-[:DEPENDS_ON {{project: $pid}}]->{{0,{MAX_DEPTH}}}(r:Release)
        WITH r, collect(DISTINCT root.name) AS roots
        MATCH (r)-[:VERSION_OF]->(:Package)-[:MAINTAINED_BY]->(m:Maintainer)
        WITH m, collect(DISTINCT r) AS owned, collect(roots) AS per_release
        WITH m, owned, reduce(acc = [], x IN per_release | acc + [y IN x WHERE NOT y IN acc]) AS roots
        RETURN m.name AS maintainer, size(owned) AS packages, size(roots) AS direct_deps_reached,
               [r IN owned | r.name][0..6] AS sample
        ORDER BY direct_deps_reached DESC, packages DESC, maintainer LIMIT $limit""",
        {"pid": pid, "limit": max(0, int(limit))},
    )


def similar(db: Store, text: str | None = None, vid: str | None = None, k: int = 8) -> list[dict]:
    """Vector search over advisory text, then show where each hit lives in the graph."""
    k = max(1, min(int(k), 100))
    if vid:
        src = db.run("MATCH (v:Vuln {id: $vid}) RETURN v.summary AS s, v.details AS d", {"vid": vid})
        if not src:
            raise KeyError(f"no advisory '{vid}' in the graph")
        cw = db.run("MATCH (:Vuln {id: $vid})-[:CLASSIFIED_AS]->(w) RETURN w.id AS c", {"vid": vid})
        text = f"{src[0]['s']} {src[0]['d'] or ''} {' '.join(c['c'] for c in cw)}"
    rows = db.run(
        """MATCH (v:Vuln)
        SEARCH v IN (VECTOR INDEX vuln_embedding FOR $q LIMIT $k) SCORE AS score
        OPTIONAL MATCH (v)-[:AFFECTS]->(r:Release)<-[:INCLUDES]-(p:Project)
        OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w:Weakness)
        RETURN v.id AS id, v.summary AS summary, v.severity AS severity, score,
               collect(DISTINCT r.name) AS packages, collect(DISTINCT p.id) AS projects,
               collect(DISTINCT w.id) AS cwes
        ORDER BY score DESC""",
        {"q": embed(text or ""), "k": k + (1 if vid else 0)},
    )
    return [r for r in rows if r["id"] != vid][:k]


def search(db: Store, text: str, k: int = 10) -> list[dict]:
    """Full-text search over advisories and package names. An exact advisory id,
    alias or package name comes first; the rest of the text is matched as plain
    words, so punctuation in a package name or a pasted title never breaks it."""
    k = max(1, min(int(k), 100))
    text = (text or "").strip()
    exact = db.run(
        """MATCH (v:Vuln) WHERE v.id = $t OR $t IN coalesce(v.aliases, [])
        RETURN 'vuln' AS kind, v.id AS id, v.summary AS label, 1000.0 AS score""",
        {"t": text},
    ) + db.run(
        """MATCH (r:Release) WHERE toLower(r.name) = toLower($t) OR toLower(r.name + '@' + r.version) = toLower($t)
        RETURN 'release' AS kind, r.key AS id, r.name + '@' + r.version AS label, 999.0 AS score ORDER BY id""",
        {"t": text},
    )
    words = " ".join(w for w in re.findall(r"[\w.]+", text) if w.upper() not in ("AND", "OR", "NOT"))
    hits = []
    if words:
        hits = db.run(
            """MATCH (v:Vuln) SEARCH v IN (FULLTEXT INDEX vuln_text FOR $q LIMIT $k) SCORE AS score
            RETURN 'vuln' AS kind, v.id AS id, v.summary AS label, score ORDER BY score DESC""",
            {"q": words, "k": k},
        ) + db.run(
            """MATCH (r:Release) SEARCH r IN (FULLTEXT INDEX release_text FOR $q LIMIT $k) SCORE AS score
            RETURN 'release' AS kind, r.key AS id, r.name + '@' + r.version AS label, score ORDER BY score DESC""",
            {"q": words, "k": k},
        )
    seen, out = set(), []
    for row in exact + sorted(hits, key=lambda x: -x["score"]):
        if row["id"] not in seen:
            seen.add(row["id"])
            out.append(row)
    return out[:k]


def shared(db: Store) -> list[dict]:
    """Vulnerabilities present in more than one scanned project."""
    rows = db.run(
        """MATCH (p:Project)-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        WITH v, collect(DISTINCT p.id) AS projects, collect(DISTINCT r.key) AS releases
        WHERE size(projects) > 1
        RETURN v.id AS id, v.summary AS summary, v.severity AS severity, v.score AS score, projects, releases"""
    )
    return _sev_sort(rows)


READ_TIMEOUT_S = 15


def read_cypher(db: Store, query: str, params: dict | None = None, limit: int = 200) -> dict:
    """Run a user/agent-supplied query, but only if Relate classifies it as read-only."""
    kind = db.classify(query, params)
    if kind != "r":
        raise PermissionError(f"Only read queries are allowed here (Relate classified this one as '{kind}').")
    # One connection serves every request, so a runaway query (a cartesian product, say) must not hold it.
    db.set_statement_timeout(READ_TIMEOUT_S)
    try:
        rows = db.run(query, params)
    finally:
        db.set_statement_timeout(None)
    limit = max(0, int(limit))
    return {"rows": rows[:limit], "truncated": len(rows) > limit, "count": len(rows)}


def schema(db: Store) -> dict:
    return {
        "nodes": {
            "Project": "a scanned codebase (id, name, ecosystem, source, scanned_at)",
            "Release": "one installed package version (key 'eco:name@version', name, version, license)",
            "Package": "a package across versions (key 'eco:name')",
            "Vuln": "an advisory (id, summary, details, severity, score, url, fixed_in, embedding)",
            "Weakness": "a CWE class (id, e.g. 'CWE-79')",
            "Maintainer": "a registry account that can publish a package",
            "SourceFile": "an application source file (path, language, test, loc, text)",
            "VexDecision": "is the project affected? (status, justification, impact_statement, tier 1|2|3|human, author, model, created_at)",
            "AgentRun": "a recorded agent session (question, answer, trace, model, usage, cost_usd)",
            "Argument": "one side of the skeptic's debate on a decision (role defender|skeptic, claim, sustained, line)",
        },
        "relationships": {
            "(Project)-[:DEPENDS_ON {project, spec}]->(Release)": "direct dependency",
            "(Release)-[:DEPENDS_ON {project, spec}]->(Release)": "transitive dependency as resolved in that project",
            "(Project)-[:INCLUDES {dev, inferred}]->(Release)": "every installed release, flat",
            "(Release)-[:VERSION_OF]->(Package)": "",
            "(Vuln)-[:AFFECTS]->(Release)": "",
            "(Vuln)-[:CLASSIFIED_AS]->(Weakness)": "",
            "(Package)-[:MAINTAINED_BY]->(Maintainer)": "",
            "(Project)-[:HAS_FILE]->(SourceFile)-[:IMPORTS {symbols, lines}]->(Package)": "what the app's own code imports",
            "(VexDecision)-[:ASSESSES]->(Vuln), -[:FOR]->(Project), -[:FOR_VERSION]->(Release), -[:EVIDENCE {line}]->(SourceFile)": "stale when FOR_VERSION is no longer INCLUDED",
            "(VexDecision)-[:INFORMED_BY {score}]->(VexDecision)": "earlier decisions the agent was shown (vector similarity) before deciding",
            "(Argument)-[:ABOUT]->(VexDecision), (Argument)-[:CITES]->(SourceFile)": "the skeptic's debate",
        },
        "counts": db.counts(),
        "tip": ("Dependency graphs are full of diamonds: never enumerate paths with [:DEPENDS_ON*]. "
                "Chains: MATCH p = SHORTEST 5 (proj)-[:DEPENDS_ON {project: $pid}]->{1,13}(r). "
                "Is x upstream of r: MATCH ANY SHORTEST (x)-[:DEPENDS_ON {project: $pid}]->{0,12}(r)."),
    }


# --- Code reachability ------------------------------------------------------

REACH_ORDER = {"used": 3, "reachable": 2, "test-only": 1, "unreferenced": 0}
_IDENT = re.compile(r"`([\w$.]+)\(?\)?`|\b([a-z]+[A-Z][\w$]*)\b|\b(\w+)\(\)")


def _advisory_identifiers(text: str) -> set[str]:
    out = set()
    for m in _IDENT.finditer(text or ""):
        tok = next(g for g in m.groups() if g)
        out.add(tok.split(".")[-1])
    return {t for t in out if len(t) > 2}


def reachability(db: Store, pid: str) -> dict[str, dict]:
    """For each vulnerability in the project: does the app's own code import the
    vulnerable package, or a package that depends on it?"""
    direct = db.run(
        """MATCH (proj:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        MATCH (r)-[:VERSION_OF]->(pk:Package)
        OPTIONAL MATCH (proj)-[:HAS_FILE]->(f:SourceFile)-[imp:IMPORTS]->(pk)
        RETURN v.id AS vid, v.summary + ' ' + coalesce(v.details, '') AS text, r.name AS package,
               collect(CASE WHEN f IS NULL THEN NULL ELSE {path: f.path, test: f.test, symbols: imp.symbols, lines: imp.lines} END) AS files""",
        {"pid": pid},
    )
    via = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        WITH DISTINCT proj
        // one breadth-first search from each release the app imports
        MATCH (proj)-[:HAS_FILE]->(:SourceFile)-[:IMPORTS]->(:Package)<-[:VERSION_OF]-(a:Release)<-[:INCLUDES]-(proj)
        WITH DISTINCT proj, a
        MATCH ap = ANY SHORTEST (a)-[:DEPENDS_ON {{project: $pid}}]->{{1,{MAX_DEPTH}}}(r:Release)
        MATCH (r)<-[:AFFECTS]-(v:Vuln)
        WITH DISTINCT proj, v, a
        MATCH (a)-[:VERSION_OF]->(apk:Package)<-[:IMPORTS]-(f:SourceFile)<-[:HAS_FILE]-(proj)
        RETURN v.id AS vid, a.name AS via, collect(DISTINCT {{path: f.path, test: f.test}}) AS files""",
        {"pid": pid},
    )
    out: dict[str, dict] = {}
    for row in direct:
        app = [f for f in row["files"] if not f["test"]]
        tests = [f for f in row["files"] if f["test"]]
        idents = _advisory_identifiers(row["text"])
        hits = sorted({s for f in app for s in f["symbols"] if s in idents})
        info = out.setdefault(row["vid"], {"level": "unreferenced", "direct_files": [], "via": [], "symbol_hits": []})
        info["direct_files"] += [f["path"] for f in app][:8]
        info["symbol_hits"] = sorted(set(info["symbol_hits"]) | set(hits))
        if app:
            info["level"] = "used"
        elif tests and info["level"] == "unreferenced":
            info["level"] = "test-only"
    for row in via:
        info = out.setdefault(row["vid"], {"level": "unreferenced", "direct_files": [], "via": [], "symbol_hits": []})
        app = [f["path"] for f in row["files"] if not f["test"]]
        if app:
            info["via"].append({"package": row["via"], "files": app[:5]})
            if REACH_ORDER[info["level"]] < REACH_ORDER["reachable"]:
                info["level"] = "reachable"
        elif info["level"] == "unreferenced":
            info["level"] = "test-only"
    for info in out.values():
        info["via"] = sorted(info["via"], key=lambda x: -len(x["files"]))[:6]
    return out


def code_usage(db: Store, pid: str, package: str) -> dict:
    """Where the app's own code imports a package, which members it touches,
    and the surrounding lines."""
    _project(db, pid)
    rows = db.run(
        """MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[imp:IMPORTS]->(pk:Package)
        WHERE toLower(pk.name) = toLower($name)
        RETURN f.path AS path, f.test AS test, imp.symbols AS symbols, imp.lines AS lines, f.text AS text""",
        {"pid": pid, "name": package},
    )
    for r in rows:
        lines = (r.pop("text") or "").splitlines()
        snippets = []
        for ln in (r["lines"] or [])[:3]:
            lo, hi = max(0, ln - 3), min(len(lines), ln + 4)
            snippets.append({"from": lo + 1, "code": "\n".join(lines[lo:hi])})
        r["snippets"] = snippets
    return {"project": pid, "package": package, "files": rows}


def read_source(db: Store, pid: str, path: str, start: int = 1, end: int = 200) -> dict:
    rows = db.run(
        "MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path}) RETURN f.text AS text, f.loc AS loc",
        {"pid": pid, "path": path},
    )
    if not rows:
        raise KeyError(f"no source file '{path}' in {pid}")
    lines = rows[0]["text"].splitlines()
    start = max(1, start)
    return {"path": path, "from": start, "lines": "\n".join(f"{i}: {l}" for i, l in enumerate(lines[start - 1:end], start)),
            "total_lines": rows[0]["loc"]}


def find_usages(db: Store, pid: str, symbol: str) -> list[dict]:
    """Grep the stored app source for an identifier (e.g. a vulnerable function name)."""
    if not (symbol or "").strip():
        raise ValueError("symbol must not be empty")
    _project(db, pid)
    rows = db.run(
        """MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile) WHERE f.text CONTAINS $sym
        RETURN f.path AS path, f.test AS test, f.text AS text LIMIT 40""",
        {"pid": pid, "sym": symbol},
    )
    out = []
    for r in rows:
        hits = [(i, l.strip()) for i, l in enumerate(r["text"].splitlines(), 1) if symbol in l][:5]
        out.append({"path": r["path"], "test": r["test"], "hits": [{"line": i, "code": c[:200]} for i, c in hits]})
    return out


def risk_graph(db: Store, pid: str) -> dict:
    """The part of the project graph worth drawing: every vulnerable release with
    the shortest chain that brings it in, its advisories, and the source files
    that import anything on that chain."""
    _project(db, pid)
    chains = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(:Vuln)
        WITH DISTINCT proj, r
        MATCH p = shortestPath((proj)-[:DEPENDS_ON*..{MAX_DEPTH + 1}]->(r))
        WHERE all(e IN relationships(p) WHERE e.project = $pid)
        RETURN [n IN nodes(p) | coalesce(n.key, n.id)] AS chain""",
        {"pid": pid},
    )
    keys = {k for c in chains for k in c["chain"][1:]}
    rel_rows = db.run(
        """MATCH (proj:Project {id: $pid})-[i:INCLUDES]->(r:Release) WHERE r.key IN $keys
        RETURN r.key AS key, r.name AS name, r.version AS version, i.dev AS dev""",
        {"pid": pid, "keys": sorted(keys)},
    )
    vrows = db.run(
        """MATCH (v:Vuln)-[:AFFECTS]->(r:Release) WHERE r.key IN $keys
        RETURN v.id AS id, v.summary AS summary, v.severity AS severity, collect(r.key) AS releases""",
        {"keys": sorted(keys)},
    )
    frows = db.run(
        """MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[:IMPORTS]->(:Package)<-[:VERSION_OF]-(r:Release)
        WHERE r.key IN $keys AND NOT f.test
        WITH r, f ORDER BY f.path
        WITH r, collect(f)[0..3] AS fs
        UNWIND fs AS f
        RETURN f.path AS path, collect(DISTINCT r.key) AS releases""",
        {"pid": pid, "keys": sorted(keys)},
    )
    reach = reachability(db, pid)
    nodes = [{"id": pid, "kind": "project", "label": pid}]
    nodes += [{"id": r["key"], "kind": "release", "label": f"{r['name']}@{r['version']}", "dev": r["dev"]} for r in rel_rows]
    nodes += [{"id": v["id"], "kind": "vuln", "label": v["id"], "summary": v["summary"], "severity": v["severity"],
               "reach": reach.get(v["id"], {}).get("level", "unreferenced")} for v in vrows]
    nodes += [{"id": "file:" + f["path"], "kind": "file", "label": f["path"].rsplit("/", 1)[-1], "path": f["path"]} for f in frows]
    edges = set()
    for c in chains:
        ch = c["chain"]
        edges.update((a, b, "DEPENDS_ON") for a, b in zip(ch, ch[1:]))
    for v in vrows:
        edges.update((v["id"], rk, "AFFECTS") for rk in v["releases"])
    for f in frows:
        edges.update(("file:" + f["path"], rk, "IMPORTS") for rk in f["releases"])
    return {"nodes": nodes, "edges": [{"source": a, "target": b, "type": t} for a, b, t in sorted(edges)]}
