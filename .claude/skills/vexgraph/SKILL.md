---
name: vexgraph
description: Answer "are we exposed to this vulnerability, and through which path?" from the Vexgraph Relate graph (data/graph). Use before adding or bumping a dependency, when triaging an advisory, or when asked why a package is installed.
---

# Vexgraph

Vexgraph keeps one project's source files, its resolved dependency tree, every matching advisory and every triage decision in an embedded Relate graph at `data/graph`.

## How to reach it

- **MCP (preferred):** `vexgraph mcp` serves typed tools: `get_reachable_vulns`, `explain_path`, `why_installed`, `get_vex_evidence`, `fix_plan`, `similar_vulns`, `verify_receipts`, `graph_schema`, `read_cypher`. It opens the store read-only by default (also beside a running `vexgraph serve`); `vexgraph mcp --write` lets `record_vex_decision` record proposals.
- **CLI:** `vexgraph funnel <project>`, `vexgraph plan <project>`, `vexgraph openvex <project>`, `vexgraph verify <project>`, `vexgraph guard 'npm install <pkg>@<version>'`.
- **Python:** `from vexgraph.store import Store, DEFAULT_STORE; db = Store(str(DEFAULT_STORE), read_only=True); db.run(cypher, params)`.

Project ids in the demo store: `owasp-nodegoat`, `owasp-juice-shop`, `owasp-pygoat`.

## Graph model

- Never enumerate paths with `[:DEPENDS_ON*..]`: lockfiles are full of diamonds and path counts explode. Use `SHORTEST k` for chains and `ANY SHORTEST` for "is X upstream of Y".
- `(Project)-[:DEPENDS_ON {project, spec}]->(Release)` direct dependencies; `(Release)-[:DEPENDS_ON {project}]->(Release)` transitive, as resolved in that project. Always filter by `{project: $pid}`.
- `(Project)-[:INCLUDES {dev, inferred}]->(Release)` every installed release, flat.
- `(Release)-[:VERSION_OF]->(Package)`, `(Vuln)-[:AFFECTS]->(Release)`, `(Vuln)-[:CLASSIFIED_AS]->(Weakness)`.
- `(Project)-[:HAS_FILE]->(SourceFile)-[:IMPORTS {symbols, lines}]->(Package)`. `'(string)'` in `symbols` means the package is loaded by name (INSTALLED_APPS, view engine, ORM dialect), which counts as used.
- `(VexDecision {status, justification, tier, review, model})-[:ASSESSES]->(Vuln)`, `-[:FOR]->(Project)`, `-[:FOR_VERSION]->(Release)`, `-[:EVIDENCE {line}]->(SourceFile)`.
- `(Argument {role: 'defender'|'skeptic', sustained})-[:ABOUT]->(VexDecision)`, `-[:CITES]->(SourceFile)`.
- `(VexDecision)-[:INFORMED_BY {score}]->(VexDecision)`: the earlier decisions the agent was shown before deciding (the judgment ledger). Runs before 10 December 2026 have none.
- Indexes: vector `vuln_embedding` (256-d), fulltext `vuln_text`, `release_text`.

## Query catalog (tested on the committed store)

Reachable advisories, with the files that pull them in:
```cypher
MATCH (p:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[:IMPORTS]->(k:Package)<-[:VERSION_OF]-(top:Release)
MATCH ANY SHORTEST (top)-[:DEPENDS_ON {project: $pid}]->{0,12}(r:Release)
MATCH (r)<-[:AFFECTS]-(v:Vuln)
WHERE NOT f.test
RETURN v.id AS vuln, v.severity AS severity, r.key AS release, collect(DISTINCT f.path)[..3] AS via_files
ORDER BY vuln LIMIT 25
```

Why is a package installed:
```cypher
MATCH (p:Project {id: $pid})-[:INCLUDES]->(r:Release {name: $pkg})
MATCH path = SHORTEST 5 (p)-[:DEPENDS_ON {project: $pid}]->{1,13}(r)
RETURN [n IN nodes(path) | coalesce(n.key, n.id)] AS chain
```

Decisions gone stale (the version they judged is no longer installed):
```cypher
MATCH (x:VexDecision)-[:FOR]->(p:Project {id: $pid}), (x)-[:FOR_VERSION]->(r:Release)
WHERE NOT (p)-[:INCLUDES]->(r) RETURN x.id AS decision, r.key AS judged LIMIT 25
```

Agent "not affected" calls no human has approved yet:
```cypher
MATCH (x:VexDecision {status: 'not_affected', tier: '3'})-[:FOR]->(:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
WHERE x.review = 'proposed' AND NOT EXISTS { MATCH (:Argument {role: 'skeptic', sustained: true})-[:ABOUT]->(x) }
RETURN v.id AS vuln, x.model AS model, x.justification AS why LIMIT 25
```

Same bug class elsewhere (vector search; SEARCH must follow MATCH):
```cypher
MATCH (v:Vuln {id: $vid})
MATCH (o:Vuln) SEARCH o IN (VECTOR INDEX vuln_embedding FOR v.embedding LIMIT 6) SCORE AS s
WHERE o.id <> v.id RETURN o.id AS id, o.summary AS summary, s LIMIT 5
```

Decisions that rest, directly or through others, on an earlier decision a person later rejected. Rejecting a decision sets these to `review: 'needs_rereview'` automatically; treat them as unsettled. (A decision made after the rejection read it and learned from it, so the `created_at` filter leaves it out.)
```cypher
MATCH (x:VexDecision)-[:INFORMED_BY*1..5]->(y:VexDecision {review: 'rejected'}), (x)-[:ASSESSES]->(v:Vuln)
WHERE x.created_at < y.reviewed_at
RETURN DISTINCT v.id AS vuln, x.status AS status, x.review AS review, y.review_reason AS rejected_because LIMIT 25
```

## Rules

- Undecided means open. Never report an advisory as safe unless a current decision says `not_affected` and it isn't refuted or rejected.
- Bind values as `$params`; bound non-aggregate results with `LIMIT`.
- Stay read-only. Recording, approving or rejecting decisions is for the web UI or the CLI, never an agent's MCP session: approval is deliberately not an MCP tool.
- Cite the dependency chain and the file:line for every claim. A not_affected call without evidence is a guess.
- Before adding or bumping a dependency, run `vexgraph guard '<install command>'` to see the advisories on the exact versions it would add. As a Claude Code PreToolUse hook (`examples/claude-code-settings.json`) it blocks installs with high or critical advisories.
