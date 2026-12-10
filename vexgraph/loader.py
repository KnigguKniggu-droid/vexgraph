"""Write a Scan into the Relate graph, atomically."""

from __future__ import annotations

from datetime import datetime, timezone

from .embed import embed
from .model import Scan
from .store import Store


def _batches(rows: list, size: int = 500):
    for i in range(0, len(rows), size):
        yield rows[i : i + size]


def load(store: Store, scan: Scan) -> dict:
    pid = scan.project_id
    stmts: list[tuple[str, dict]] = []

    # A re-scan replaces this project's edges; shared Release/Vuln nodes stay.
    stmts.append(("MATCH (p:Project {id: $pid})-[r:INCLUDES|DEPENDS_ON]->() DELETE r", {"pid": pid}))
    stmts.append(("MATCH ()-[r:DEPENDS_ON {project: $pid}]->() DELETE r", {"pid": pid}))
    # Source files are kept (decisions point at them as evidence); only their links are rebuilt.
    stmts.append(("MATCH (:Project {id: $pid})-[h:HAS_FILE]->(f:SourceFile) OPTIONAL MATCH (f)-[i:IMPORTS]->() DELETE i, h", {"pid": pid}))
    stmts.append((
        "MERGE (p:Project {id: $pid}) SET p.name = $name, p.ecosystem = $eco, p.source = $src, p.scanned_at = $at, p.code_truncated = $trunc",
        {"pid": pid, "trunc": scan.code_truncated, "name": scan.project_name, "eco": scan.ecosystem, "src": scan.source,
         "at": datetime.now(timezone.utc).isoformat(timespec="seconds")},
    ))

    rels = [
        {"key": r.key, "eco": r.ecosystem, "name": r.name, "version": r.version,
         "license": r.license, "pkg": f"{r.ecosystem}:{r.name}", "dev": r.dev, "inferred": r.inferred}
        for r in scan.releases.values()
    ]
    for b in _batches(rels):
        stmts.append((
            """UNWIND $rows AS row
            MERGE (pk:Package {key: row.pkg}) SET pk.name = row.name, pk.ecosystem = row.eco
            MERGE (r:Release {key: row.key})
              SET r.name = row.name, r.version = row.version, r.ecosystem = row.eco, r.license = row.license
            MERGE (r)-[:VERSION_OF]->(pk)
            WITH r, row MATCH (p:Project {id: $pid})
            CREATE (p)-[:INCLUDES {dev: row.dev, inferred: row.inferred}]->(r)""",
            {"rows": b, "pid": pid},
        ))

    direct = [{"to": t, "spec": s} for f, t, s in scan.edges if f is None]
    trans = [{"from": f, "to": t, "spec": s} for f, t, s in scan.edges if f is not None]
    stmts.append((
        """UNWIND $rows AS row MATCH (p:Project {id: $pid}), (r:Release {key: row.to})
        CREATE (p)-[:DEPENDS_ON {project: $pid, spec: row.spec}]->(r)""",
        {"rows": direct, "pid": pid},
    ))
    for b in _batches(trans, 1000):
        stmts.append((
            """UNWIND $rows AS row MATCH (a:Release {key: row.from}), (b:Release {key: row.to})
            CREATE (a)-[:DEPENDS_ON {project: $pid, spec: row.spec}]->(b)""",
            {"rows": b, "pid": pid},
        ))

    vulns = [
        {"id": v.id, "summary": v.summary, "details": v.details, "aliases": v.aliases,
         "severity": v.severity, "score": v.score, "url": v.url, "range": v.affected_range,
         "fixed_in": v.fixed_in, "source": v.source, "cwes": v.cwes,
         "npm_lines": ([l.strip() for l in v.affected_range.split(" ", 1)[1].split("||")]
                       if scan.ecosystem == "npm" and " " in v.affected_range else None),
         "releases": sorted(v.release_keys), "emb": embed(f"{v.summary} {v.details} {' '.join(v.cwes)}")}
        for v in scan.vulns.values()
    ]
    for b in _batches(vulns, 200):
        stmts.append((
            """UNWIND $rows AS row
            MERGE (v:Vuln {id: row.id})
              SET v.summary = row.summary, v.details = row.details, v.aliases = row.aliases,
                  v.severity = row.severity, v.score = row.score, v.url = row.url,
                  v.fixed_in = row.fixed_in, v.source = row.source,
                  // Vuln nodes are shared by every project. Each scan only sees the
                  // ranges that hit its own versions, so add to the range, never replace it.
                  v.affected_range = CASE
                    WHEN v.affected_range IS NULL OR v.affected_range = '' OR row.range STARTS WITH v.affected_range THEN row.range
                    WHEN row.npm_lines IS NULL THEN v.affected_range
                    ELSE reduce(acc = v.affected_range, l IN row.npm_lines |
                           CASE WHEN acc CONTAINS l THEN acc ELSE acc + ' || ' + l END) END,
                  v.embedding = vector(row.emb, 256, FLOAT32)
            WITH v, row
            UNWIND row.releases AS rk
            MATCH (r:Release {key: rk})
            MERGE (v)-[:AFFECTS]->(r)""",
            {"rows": b},
        ))
        cwe_rows = [{"id": v["id"], "cwe": c} for v in b for c in v["cwes"]]
        if cwe_rows:
            stmts.append((
                """UNWIND $rows AS row MATCH (v:Vuln {id: row.id})
                MERGE (w:Weakness {id: row.cwe}) MERGE (v)-[:CLASSIFIED_AS]->(w)""",
                {"rows": cwe_rows},
            ))

    mrows = [{"pkg": k, "name": n} for k, names in scan.maintainers.items() for n in names]
    for b in _batches(mrows, 1000):
        stmts.append((
            """UNWIND $rows AS row MATCH (pk:Package {key: row.pkg})
            MERGE (m:Maintainer {name: row.name}) MERGE (pk)-[:MAINTAINED_BY]->(m)""",
            {"rows": b},
        ))

    pkgs = {f"{r.ecosystem}:{r.name}" for r in scan.releases.values()}
    direct = {f"{scan.ecosystem}:{scan.releases[to].name}" for frm, to, _ in scan.edges
              if frm is None and to in scan.releases}
    frows = [
        {"key": f"{pid}:{f.path}", "path": f.path, "lang": f.language, "test": f.test, "loc": f.loc,
         "text": f.text,
         "imports": [{"pkg": f"{scan.ecosystem}:{name}", "symbols": sorted(i.symbols)[:80], "lines": i.lines[:20]}
                     for name, i in f.imports.items()
                     if f"{scan.ecosystem}:{name}" in (direct if i.by_string else pkgs)]}
        for f in scan.files
    ]
    # Every source file is stored, not only the ones that import a package: the agent
    # needs to read the glue (route tables, app setup) that decides what is reachable.
    for b in _batches(frows, 100):
        stmts.append((
            """UNWIND $rows AS row MATCH (p:Project {id: $pid})
            MERGE (f:SourceFile {key: row.key})
              SET f.path = row.path, f.language = row.lang, f.test = row.test, f.loc = row.loc, f.text = row.text
            CREATE (p)-[:HAS_FILE]->(f)""",
            {"rows": b, "pid": pid},
        ))
    irows = [{"key": f["key"], "imports": f["imports"]} for f in frows if f["imports"]]
    for b in _batches(irows, 100):
        stmts.append((
            """UNWIND $rows AS row MATCH (f:SourceFile {key: row.key})
            WITH f, row UNWIND row.imports AS imp
            MATCH (pk:Package {key: imp.pkg})
            CREATE (f)-[:IMPORTS {symbols: imp.symbols, lines: imp.lines}]->(pk)""",
            {"rows": b},
        ))

    store.transaction(stmts)
    return {"project": pid, "releases": len(rels), "edges": len(scan.edges), "vulns": len(vulns),
            "source_files": len(frows)}
