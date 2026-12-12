# Handoff: everything about Vexgraph

For a new teammate and their coding agent. It covers the history, the decisions and why they were made,
the rules that bit us, and where the work stands now. Read all of it before changing anything. The README
is the pitch for judges; this file is the context behind it.

Snapshot: main at PR 17, Friday Dec 11 2026, early morning CST.

---

## 0. What Vexgraph is and what it does

### The problem

Every dependency scanner (npm audit, Dependabot, pip-audit, OSV) works the same way: it matches installed
versions against advisories and prints the list. On three well-known OWASP training apps that list is
**543 advisories**. Most sit in build tools, test runners, or functions the app never calls, so teams either
drown in the list or mute it blindly, and a muted real bug ships. The facts that settle each advisory are
relationships: which file imports the package, through which chain the vulnerable version arrives, and who
already decided what about it. That is a graph problem, so Vexgraph is built on one.

**Who it's for:** application developers and security engineers triaging scanner output; teams that need
VEX (Vulnerability Exploitability eXchange) statements for customers or compliance; and coding agents
(Claude Code) that add dependencies and need to know what's safe.

### The pipeline, end to end

1. **Scan** (`vexgraph scan <repo URL | folder | lockfile>`). Reads npm `package-lock.json` (v2/v3) or Python
   `requirements.txt`; resolves the full dependency tree (PyPI metadata, read from the wheel or sdist when
   PyPI's JSON has none; unpinned deps marked `inferred`); fetches advisories from the npm advisory database,
   PyPI's JSON API and the OSV export; scans JS/TS/Python source for imports with file and line; records
   maintainers and CWEs.
2. **Load into Relate.** Everything lands in one embedded Relate graph (directory store `data/graph/`).
   Advisory text gets a vector embedding (offline hashing model, no download) and a fulltext index.
3. **Reachability.** Variable-length traversals over `DEPENDS_ON` find every chain that brings a vulnerable
   release into the project, and whether any source file imports something on that chain.
4. **Tier 1 rules** (`vexgraph rules`, no AI): close what the graph proves: dev-only packages, test/build
   tooling, no code path from any source file. Framework-loaded packages (Django `INSTALLED_APPS`, Express
   view engine) count as used. These decisions get `medium` confidence and an OpenVEX justification.
5. **Tier 2 symbol pre-screen:** flags advisories whose named functions never appear in the code, but leaves
   them open.
6. **Tier 3 Claude agent** (`vexgraph triage <project> -n N`, needs a key): works through what the rules left
   open using 16 read-only graph tools (every tool is Cypher). It may look up prior decisions on similar
   advisories by **vector search**. It proposes affected / not_affected / under_investigation, citing the
   file and line.
7. **Skeptic agent:** attacks every not_affected proposal, looking for a caller, middleware or untrusted input.
   Both sides are stored as `Argument` nodes citing source files. A sustained objection reopens the advisory.
8. **Receipts** (`vexgraph verify`): re-checks every cited file:line against the stored source; a citation
   that doesn't check out fails closed to under_investigation.
9. **Human review** (`vexgraph review`): approve, or reject with a reason. `vexgraph triage <p> --learn -n 3`
   re-decides the open advisories most like the reviewed ones, shows the agent the verdicts, and links its new
   decisions to them with `INFORMED_BY`. A rejection taints decisions that learned from the rejected one.
10. **Staleness:** each decision links to the exact `Release` it judged (`FOR_VERSION`). When the lockfile
    moves to another version, the old decision no longer applies, so it shows as stale and the advisory is
    back in the queue.
11. **Outputs:** OpenVEX JSON (`vexgraph openvex`), a safe upgrade plan (`vexgraph plan`), what-if upgrades in a
    rolled-back transaction (`vexgraph simulate <p> <pkg> <version>`), a CI gate (`vexgraph check`, exit 1 on
    affected or open; `--write-baseline` / `--baseline` to fail only on new risk), and the install guard
    (`vexgraph guard`, a Claude Code PreToolUse hook that blocks installs of known-bad versions and of
    packages the registry has never heard of).

### The graph model (committed store, counts as of now)

Nodes: `Project` (3), `SourceFile` (842, with `text` for receipts), `Package` (1,472), `Release` (2,131, one
per package version, key `eco:name@version`), `Vuln` (497 advisories, with `embedding`, summary, details,
ranges, fixes), `Weakness` (133 CWEs), `Maintainer` (884), `VexDecision` (270: status, justification, tier,
model, prompt hash, review state), `Argument` (20, agent vs skeptic), `AgentRun` (3, tokens and cost).

Relationships:

```
(Project)-[:DEPENDS_ON]->(Release)            direct deps
(Release)-[:DEPENDS_ON {project}]->(Release)  resolved tree, per project
(Project)-[:INCLUDES]->(Release)              everything installed
(Release)-[:VERSION_OF]->(Package)
(Package)-[:MAINTAINED_BY]->(Maintainer)
(Project)-[:HAS_FILE]->(SourceFile)-[:IMPORTS {line, symbols}]->(Package)
(Vuln)-[:AFFECTS]->(Release)
(Vuln)-[:CLASSIFIED_AS]->(Weakness)
(VexDecision)-[:ASSESSES]->(Vuln)
(VexDecision)-[:FOR]->(Project)
(VexDecision)-[:FOR_VERSION]->(Release)
(VexDecision)-[:EVIDENCE]->(SourceFile)
(VexDecision)-[:INFORMED_BY {score}]->(VexDecision)  earlier decisions or human verdicts the agent was shown (0 in the store until the RUNBOOK run)
(Argument)-[:ABOUT]->(VexDecision), (Argument)-[:CITES]->(SourceFile)
(AgentRun)-[:ABOUT]->(Project)
```

Indexes: uniqueness constraints on ids and keys, vector index `vuln_embedding`, fulltext `vuln_text` and
`release_text`. Live schema: `GET /api/schema` or the MCP `graph_schema` tool.

### The interfaces and how to run each

| Interface | Run it | What it gives you |
|---|---|---|
| **CLI** | `pip install -e ".[dev]"`, then `vexgraph <cmd>` | `scan`, `seed`, `rules`, `funnel`, `triage`, `review`, `ask`, `verify`, `plan`, `simulate`, `openvex`, `check`, `guard`, `serve`, `mcp`, `export-static` (`vexgraph -h`). Read-only ones are safe on the committed store: `funnel`, `plan`, `openvex`, `verify`, `check`, `simulate` (rolls back), `guard` |
| **Web app** (FastAPI + vanilla JS) | `vexgraph serve`, open http://127.0.0.1:8000 | Same UI as Pages, backed by the Python server (`/api/...`); can scan uploads and write decisions, so **don't use its write actions on the committed store** |
| **GitHub Pages demo** | https://kniggukniggu-droid.github.io/vexgraph/ opens on the landing page; the app is https://kniggukniggu-droid.github.io/vexgraph/app.html, and root links with app state (`?project=`, `?vuln=`) forward to it (built from `docs/`; locally `python -m http.server 8080 -d docs`) | No install. Relate WASM 1.6.0 rebuilds the whole graph in a Web Worker in ~2 s. Writes are refused; the in-tab agent's writes land only in the browser copy |
| **MCP server** | `vexgraph mcp` (stdio, read-only; `--write` to let `record_vex_decision` record proposals); `.mcp.json` also wires Relate's own read-only MCP: `relate serve --mcp stdio --database data/graph --read-only` | Tools: `list_projects`, `project_vulns`, `vuln_paths`, `why_installed`, `fix_plan`, `dependents`, `similar_vulns`, `graph_schema`, `read_cypher`, `get_reachable_vulns`, `explain_path`, `get_vex_evidence`, `verify_receipts`, `safe_upgrade_plan` |
| **Claude Code skill** | `.claude/skills/vexgraph/SKILL.md` (loads automatically in this repo) | "Are we exposed, and through which path?" recipes, including the ledger and taint queries |
| **Install guard hook** | `examples/claude-code-settings.json` (PreToolUse → `vexgraph guard --hook`) | Exit 2 blocks the install with the reason |
| **CI gate** | `examples/vexgraph-gate.yml` | Fails a PR on affected or new advisories, with a job summary |
| **Relate's own tools** | README "Open the store with Relate's own tools" | Proves the store is a plain Relate database |

**The UI** (same on Pages and `serve`): a header with the live Relate status, project picker and command bar;
the summary column (headline count, timeline funnel of rules / agent / open); the graph stage (3D by default
on desktop with WebGL, 2D cytoscape toggle; ember particle sea underneath; hero caption with Cypher / Simulate
/ Agent shortcuts that folds away once you explore); and the side panel with tabs:

- **Vulnerabilities:** the advisory list, filterable. Click one to open it.
- **Detail:** sectioned cards for the advisory: chains that bring it in (lit up on the graph), the importing
  file and line, the recorded decision with evidence, the agent/skeptic arguments, "Show the Cypher behind this
  view", "copy link to this" (deep links `?project=...&vuln=...`).
- **Cypher:** syntax-highlighted editor (Ctrl/Cmd+Enter runs) with example presets (deepest chains, vector
  "same bug class", fulltext, ledger, etc.); results as data tables; **Show plan** gives Relate's query plan;
  every result lights its nodes in the graph and surges the sea.
- **Simulate:** pick a package and version; Relate begins a transaction, re-matches advisories, shows what
  clears and which decisions go stale, then rolls back.
- **Agent:** without a key it replays the recorded Opus run (every tool call with its Cypher). With a key
  pasted (kept in the tab only) it runs the triage agent live from the browser via the bundled Anthropic TS
  SDK; tools are Cypher on the WASM graph. `serve` mode uses `ANTHROPIC_API_KEY` from the environment.

---

## 1. The hackathon

- **Event:** Relate by Neo4j Hackathon ("Context, connected"), Devpost, online. Relate is Neo4j's open-source
  embedded graph database for AI agents (Rust/Python library, CLI, WASM in the browser, Cypher, MCP).
- **Deadline: Friday Dec 11 2026, 8:00 PM CST (6:00 PM PST).** Plan to submit by 5 PM PST at the latest
  (Devpost allows edits until the deadline). Treat ~5 PM CST as a feature freeze: after that, bug fixes only.
- **Prizes:** Mac Studio, Mac mini, Mac mini. About 1,700 participants and ~370 gallery entries by Dec 10.
- **Judges:** Neo4j product and DevRel people (Michael Hunger, ABK, William Lyon, Oskar Hane, Yaru Lin, Kate
  Smith, Jennifer Reif, Stephen Chin). They clone, run and explore without asking us anything. Michael Hunger
  wrote the relate-ideas repo that Vexgraph implements.
- **Judging criteria (points):**

  | Criterion | Pts | Where Vexgraph answers it |
  |---|---|---|
  | Relate and connected context | 30 | Live Relate WASM on Pages (any Cypher, vector + fulltext SEARCH, query plan, rolled-back what-if); variable-length reachability; vector memory of decisions; agent tools are Cypher; `INFORMED_BY` provenance; MCP; committed directory store |
  | Functionality and completeness | 25 | Full loop works end to end: scan, rules, agent + skeptic, review, verify, OpenVEX, CI gate, install guard, MCP, Pages |
  | Usefulness | 20 | Real problem (scanner noise), benchmark with a "silently wrong safe" column, real-app survey (39% cleared with no AI), CI and Claude Code hook |
  | Documentation and reproducibility | 15 | README with criteria map and "Judges start here", every README number and Cypher block tested, cold-clone CI |
  | Creativity | 10 | Agent and skeptic argue inside the graph; decisions go stale on version change; human rejections taint what learned from them |

- **Rules that matter (relate.devpost.com/rules):** repo public with topic `relate` (we also have
  `relate-neo4j-hackathon`) and **kept public through Dec 17**; README must say how and why Relate is used
  and which mode; a persistent store judges can inspect; working code with Relate actually running; demo
  video up to 2 minutes, viewable signed out, own work, no unlicensed music; a statement of Relate
  capabilities, third-party tools and AI tools used. LLM features: **"judges will supply their own API
  keys"**, the README must name provider, model and where to enter the key, never commit keys, and
  key-needing features must be shown in the video. Don't alter the Relate logo or imply Neo4j endorsement.
  Work must have started after Nov 11 (Vexgraph started Dec 9).

## 2. Story, numbers and positioning

Section 0 explains what the product does. This section is what we tell judges about it.

**The demo story (used everywhere: landing view, video, thumbnail):** qs `GHSA-hrpp-h998-j3pp` in OWASP
NodeGoat. No file requires qs, so a plain import check calls it safe. But Express parses every query string
with `qs.parse(str, {allowPrototypes: true})` (express 4.16.4 `lib/utils.js:291`), so attacker input reaches
the prototype-pollution bug. Vexgraph follows the chain and keeps it open. Deep link:
`?project=owasp-nodegoat&vuln=GHSA-hrpp-h998-j3pp`.

**Headline numbers** (all pinned by `tests/test_readme_numbers.py`, so changing data breaks the build until
the README is updated): 543 advisories across OWASP NodeGoat, Juice Shop and PyGoat; rules close 228 with no
AI; graph is 6,255 nodes / 15,395 relationships; benchmark of 31 hand-labelled advisories (10 real, 21
noise): rules clear 9/21 with 0 wrong, full pipeline clears 19/21, keeps 10/10 real ones open, 0 silently
wrong "safe" calls, $1.89 on Opus; a direct-import check wrongly clears the qs trap; rules alone clear 183 of
464 advisories (39%) across ten popular real apps (Uptime Kuma, Jitsi Meet, Insomnia, Bitwarden and others).

**Positioning versus rivals** (from gallery audits, Dec 9-10). Nobody else outputs OpenVEX, runs LLM triage
with evidence edges, tracks decision staleness, or reuses decisions by vector search.

| Rival | What it does | Why we differ |
|---|---|---|
| **TraceLens** (strongest direct rival) | Checks AI-written "package X is safe" claims against an 11k-node OSV graph; 259 tests, 93k-row eval | Judges the sentence, not your code; its browser view is exported data, not live Relate. We judge reachability, write OpenVEX tied to file:line, run live Relate, and bound the model's authority |
| **Blast** (relate-blast) | Multi-lockfile + OSV, `drill`, `fix`, CI diff gate, Pages viewer | No LLM; matches by version only and says it can't tell if code calls the vuln |
| **slopstop** | Pre-install hook for coding agents (fake packages, typosquats, vulns) | No LLM, no reachability, no hosted demo. We absorbed the slopsquat guard (PR 9) |
| **Relate Supply Chain Intelligence**, **decisis**, **Shear**, **CyberGraph** | Browser lockfile views, ADR/import rules, attack paths, toy CVE graph | No agent triage, no VEX, no decision memory |

What the top gallery entries share, and we matched: a measured result against a baseline, a real dataset
with a number in the tagline, a no-install live demo, "Judges start here", shown Cypher behind every answer,
rolled-back what-ifs, fail-closed verdicts, CI exit codes, Python/WASM parity tests, an honest Limits
section, a criteria map, README numbers checked by tests (Hop by Hop's bar).

Bounded model authority (say it whenever the agent comes up): rules decide first, the agent only sees what
they leave open, a not_affected without a verifiable citation drops to under_investigation
(`test_bad_evidence_fails_closed`), the skeptic can refute it, and nothing is approved until a person signs.

## 3. Timeline of decisions

- **Dec 9:** goal set: win; meet every criterion and checklist item; Python backend plus a full browser
  frontend. First idea "Blast Radius" (dependency + vuln graph). The gallery audit found "Blast Radius"
  taken three times and Blast/slopstop already doing lockfile + OSV, so the **pivot** was approved:
  headline becomes code reachability + tiered LLM triage writing VEX decisions with file:line evidence +
  staleness + vector reuse. Built first as "Faultline" (PR 1), renamed **Vexgraph** because Faultline
  collided with a gallery entry. Google AI Mode was used repeatedly as a mock judge; its ranked asks
  (benchmark, receipts check, skeptic agent, propose-and-approve, real-app survey, install guard) were built.
- **Dec 9 blocker found by a cold clone:** the committed store wouldn't open because `.gitignore` dropped
  `data/graph/.relate.lock` and `wal/.relate.lock`. They must stay committed (documented in README "Found
  in Relate").
- **Dec 10 research check** against papers (VulTracer NDSS 2026, Latendresse ASE 2022, Mir SANER 2023,
  VEX-Bench, SCARVA) found our own benchmark label for django-allauth SAML in PyGoat was wrong (SAML isn't
  enabled). Relabelled not_affected and added the qs case as the sharper story.
- **Dec 10 models:** judges' default `claude-sonnet-5-5`; the committed benchmark run used
  `claude-opus-5-5`. The run happened on Kartikeya's PC because the cloud sandbox can't reach his key; the
  key stayed in a local key manager (key-condom) and was passed as `ANTHROPIC_API_KEY` for one command.
  Result: 22 advisories, 191 tool calls, **$1.89**, 0 wrong. The agent left swig (NodeGoat) and Pillow
  GHSA-9v9v (PyGoat) under investigation for lack of evidence (templates, Dockerfile not in the graph).
  **This run lives in `data/graph` and cannot be re-created before the deadline.**
- **Dec 10, no shared key:** we decided not to build a proxy or shared key for judges ("judges will supply
  their own API keys"; don't share access codes). Judges use their own key in the Agent tab, or see the
  recorded Opus run with no key.
- **Dec 10, from relate-ideas:** Michael Hunger's `dependency-radar` and `the-judgment-ledger` ideas are
  essentially Vexgraph, and the README cites them. That led to live Relate WASM on Pages, the skill,
  `.mcp.json` (Vexgraph tools + Relate's own read-only MCP), and `INFORMED_BY` ledger edges.
- **Dec 10 evening:** security hardening, query stress tests, gallery passes, human review loop, then the
  UI push (see section 6).

## 4. Every PR so far

| PR | What it did |
|---|---|
| 1 | First full build (as Faultline): Relate store, npm + PyPI ingest, import scan, funnel, agent, OpenVEX, simulate, CI gate, FastAPI + Cytoscape UI, MCP, CLI |
| 2 | README pipeline diagram and one-workflow line, agent Cypher visible in replay, WASM fallback note, OpenVEX schema test, site stress fixes (runaway query, phone overflow, bad deep link, junk simulate input) |
| 3 | Security: Pages CSP (key can only go to api.anthropic.com), safeUrl for advisory links, server Host/Origin checks (CSRF), safe clone, 15 s statement timeout, read-only CI token, SECURITY.md |
| 4 | Query stress test vs a plain-Python BFS: fixed cyclic chains, depth off-by-one, PyPI what-if version rule |
| 5 | Front-page polish: intro shortcuts, "Relate WASM live" pill, load-in motion, keyboard tabs, reduced motion |
| 6 | Closed, superseded by 7 |
| 7 | `export-static` now generates the CSP (it used to drop it on rebuild) |
| 8 | GQL path selectors (`ANY SHORTEST`, `SHORTEST k`) for reachability: 48 s to 0.2 s on dense lockfiles; hardened query inputs |
| 9 | Install guard blocks hallucinated packages; CI baseline gate; WASM statement timeout; README criteria map; README numbers pinned by a test; "Found in Relate" |
| 10 | Hotfix: a merge dropped one `}` in style.css and hid every desktop style; asset `?v=` tags added |
| 11 | Redesign "the graph is the stage": warm black stage, glass panels, Archivo display type, big numbers |
| 12 | Quote URL ids in the "Show the Cypher" query (injection-safe) |
| 13 | Human review loop (`vexgraph review`, `triage --learn`), RUNBOOK.md, PR gate example, latency numbers, bounded-authority line |
| 14 | 3D risk graph (vendored 3d-force-graph), query results light up paths in 3D and 2D, 2D fallback |
| 15 | First handoff version and CLAUDE.md |
| 16 | Panel overhaul (`ui.js`: icons, command bar, timeline funnel, detail cards, syntax-highlighted Cypher, data-tool tables, empty/loading states) and the "ember sea" WebGL particle field (`flowwave.js`) that surges on queries |
| 17 | Detail cards on deep links |
| 18 | This full-context handoff |
| 39 | `vexgraph sarif`: SARIF 2.1.0 for GitHub Code Scanning, one alert per advisory at the importing file:line (lockfile line 1 if unreached), enforced not_affected as suppressions; upload + dismiss-alerts job in the gate example; schema-validated in `tests/test_sarif.py` |

Tests: 148 pytest cases plus the two Node checks, all green on main.

## 5. Architecture

| Path | What it is | Rule |
|---|---|---|
| `vexgraph/` | Python package and CLI. `server.py` FastAPI, `queries.py` Cypher, `agent.py` triage + skeptic, `guard.py`, `vex.py` OpenVEX, `static_export.py` Pages build, `mcp_server.py` | |
| `data/graph/` | Committed Relate **directory store** (mode chosen so the web app can write while MCP reads) | **Never reseed, rescan, triage or review into it.** Keep both `.relate.lock` files committed. CI fails if anything changes it |
| `web/` | UI source: `index.html`, `style.css`, `app.js` (2D cytoscape, tabs, examples), `ui.js` (panel overhaul), `graph3d.js` (3D), `flowwave.js` (particle sea), `tour.js` (intro, motion), `relate-live.js` + `relate-worker.js` (Relate WASM in a worker), `browser-agent.js` (in-tab Claude agent), `vendor/` | **Edit here** |
| `docs/` | Generated Pages build (UI copy + `data/graph.json` + precomputed API JSON) | Rebuild with `vexgraph export-static`; never hand-edit |
| `tests/` | pytest suite; `wasm_check.mjs` (WASM answers like the server); `agent_tools_check.mjs` | README numbers and README/skill Cypher blocks are executed by tests |
| `bench/` | `run.py` prints the benchmark; `agent_run.py` was the paid run (don't run); `survey.py`; latency | |

Front-end rules that bit us:

- **Self-host everything.** CSP is `script-src 'self'` (plus `'wasm-unsafe-eval'` and one hashed inline
  flag), `connect-src 'self' https://api.anthropic.com`, fonts only from Google Fonts (`font-src` has no
  `'self'`; add it in `pages_csp()` if you self-host a font). The CSP is generated in
  `vexgraph/static_export.py` `pages_csp()`; `server.py` has its own for `vexgraph serve`. Never loosen it:
  it is what keeps a judge's API key from leaving the tab.
- `web/index.html` must keep exactly one viewport meta and the `cytoscape.min.js` script tag, or
  `export-static` refuses (it injects the CSP and hashed flag there). Editing the inline flag line means the
  hash changes (handled by the export).
- **Bump `?v=` tags** in `web/index.html` whenever CSS or JS changes, or judges see a cached old site.
- After any `style.css` merge, check `{` and `}` counts match (PR 10).
- New library: vendor it byte-identical from npm with its LICENSE in `web/vendor/`, lazy-load if heavy, and
  add it to README "Built with" and the Devpost statement.
- `prefers-reduced-motion` must switch off orbit, particles and tweens; WebGL failure must fall back to 2D.

## 6. UI history and design direction

What Kartikeya reacted to, in order:

1. PR 5 polish: "looks exactly the same / horrible" (partly the PR 10 missing-brace bug, partly too subtle).
   **Lesson: subtle changes don't land. Every UI change must be unmistakable at a glance.**
2. PR 11 redesign: accepted.
3. PR 14 3D graph: "the 3D graph is good", but "the rest of the UI still looks the same and really basic".
4. PR 16 panel overhaul plus particle sea: just shipped; his reaction isn't in yet.

What he wants: **bold, premium, unmistakably different; 3D; glowing particle seas; a real product feel**,
"to a whole other level". References he gave (borrow craft, never copy a look):

- A motionsites.ai motorsport portfolio brief (three.js scroll-pinned spiral of cards): taken were design
  tokens, easing curves, staggered load-in, counting numbers, shared-element open of an advisory,
  keyboard + reduced motion. **The scroll-pinned hero was rejected:** judges must reach Cypher, Simulate and
  Agent in one click.
- motionsites.ai "Solar Fog": layered stage, one clock, motion generated in code not video.
- getlayers.ai "Flow Wave" (free prompt): full-screen sheet of glowing points on two-octave noise, coloured by
  height, parted by the cursor. Rebuilt in plain WebGL in `flowwave.js`, recoloured to fault red, surging when
  a query lights nodes, a simulation runs or the agent answers.

**Direction from Dec 11 (William, agreed to go ahead): light everywhere.** This reverses the dark red and black
look above. Palette is a trio: ground `#f3f4f6` (about 60% of the screen), crimson base `#d4163a` (about 30%: big
type, buttons, the scroll shift), acid lime `#c6e400` as the one pop (5% at most: the qs chain, the one loud number,
the focus halo). Lime is a fill only, always with ink `#221010` text or an ink ring, because it is 1.3:1 on the
ground; lime-family small text is `#607000`. Body text is ink `#221010`, secondary text `#7b6363`, rules `#cac6c7`.
Every text pair passes WCAG AA. No near-black grounds anywhere; the landing's contrast moment shifts the ground to
crimson, never to black. Glow only where something emits light (additive blending vanishes on a light ground).
Type: Hanken Grotesk (sans, 750–900 for display), JetBrains Mono for code and data.

The landing (`story.html`, same URL) opens on a half globe built from NodeGoat's own graph with the qs chain lit,
"VEXGRAPH" set huge behind it, and two data marquees (real advisory IDs and chains, never slogans) with one
Pause motion control. Scroll pinning is allowed on the landing only (the qs flythrough); the app stays unpinned.
Headings avoid the "two short sentences with periods" rhythm (and its em-dash swap).

Known leftover: iPad header overflow was reported once (810 px viewport); re-check after PR 16.

## 7. Run and check

```
pip install -e ".[dev]"            # Python 3.10+, git on PATH
vexgraph serve                     # http://127.0.0.1:8000, reads data/graph
vexgraph export-static             # rebuild docs/ after any web/ change
python -m http.server 8080 -d docs # serve the Pages build locally
```

Checks (CI "cold-clone check" runs all of them on every push and PR):

```
pytest -q
python bench/run.py
node tests/wasm_check.mjs docs        # Node 22
node tests/agent_tools_check.mjs
git status --porcelain data/graph     # must print nothing
```

Browser check for any UI change, against `docs/` served locally, with the page's CSP:

- Widths 1440, 1100, 960, 800, 700, 560, 400 (and 810 for iPad). `scrollWidth` must equal the viewport width.
- Wait ~7 s before a screenshot (load-in animations). Zero console errors and zero CSP violations.
- Every tab: Vulnerabilities, Detail, Cypher (run "Deepest vulnerable chains": nodes light up in 3D, the sea
  surges), Simulate, Agent (no key shows the recorded run; a fake key must give a clean 401).
- Deep link `?project=owasp-nodegoat&vuln=GHSA-hrpp-h998-j3pp`; an unknown id must fail gracefully.
- Reduced motion on; WebGL off (2D fallback).
- Note: the cloud sandbox can't reach github.io or api.anthropic.com; real-key and live-site checks need a
  real machine.

## 8. Verified Relate 1.6 quirks (save yourself the hunt)

- Python: `pip install relate-db`, `import relate`, `relate.connect(path)`. Connections are thread-affine.
  A `.rl` single file allows one process; a directory store allows readers beside a writer.
- `SEARCH` (vector/fulltext) must follow a `MATCH`. `SEARCH COMBINE` isn't supported. No APOC. Ontology
  procedures aren't in WASM.
- Var-length paths don't reuse edges but can revisit nodes, and real lockfiles have cycles (NodeGoat
  babel-traverse/babel-types). Chain queries need
  `WHERE all(n IN nodes(p) WHERE single(m IN nodes(p) WHERE m = n))`.
- **Never write reachability as `[:DEPENDS_ON*0..12]`**: diamonds make it exponential (48 s). Use GQL
  `ANY SHORTEST` / `SHORTEST k (a)-[:DEPENDS_ON {project:$pid}]->{1,13}(b)` (k >= 1). `EXISTS{}` with
  var-length is exponential on a miss. NodeGoat's max depth is 12; shortestPath needs `*..13`.
- `@relate/relate-wasm` 1.6.0 (npm) has no `openBundle`; we load `docs/data/graph.json` with labelled
  endpoints and a per-label index on a temp id (otherwise it hangs). WASM has `classify()`, begin/rollback
  and `setStatementTimeout` (10 s in the UI).
- PyPI fix rule: safe if version >= newest fix, or >= a fix on its own major.minor line, compared with
  `packaging.Version`. The JS copy in `web/relate-live.js` must match (wasm_check asserts it).
- `mcp` pip package 2.x renamed FastMCP to `MCPServer` (`from mcp.server.mcpserver import MCPServer`).

## 9. Security invariants

- The Pages Agent tab holds a judge's key in memory only; CSP lets it reach only `api.anthropic.com`.
- Advisory links go through `safeUrl`; text from advisories, package names and URL params must never reach
  `innerHTML` unescaped. Ids in "Show the Cypher" are quoted.
- The Cypher console and agent tools run only statements Relate `classify()` marks read-only; writes are
  refused; statement timeouts on server (15 s) and WASM (10 s).
- Server checks Host/Origin (`VEXGRAPH_ALLOWED_HOSTS` to serve elsewhere). CI token is read-only.
- Verified clean on Dec 10: vendored libraries byte-identical to npm, pip-audit clean, no keys in history.

## 10. Open items before the deadline

1. **Human review run (Kartikeya, on his PC).** Dec 11: an independent Claude audit pass is now stored on all 22 proposals (`x.audit` agrees/disagrees, `x.audit_reason`, `x.audit_by`; 19 agree, 3 disagree). It never changes `review` or enforcement (`test_audit_pass_is_evidence_not_a_sign_off`); a person still signs. `RUNBOOK.md`: `vexgraph review` on the 22 proposals, then
   `triage <project> --learn -n 3` per project (~$0.50), push branch `review-run`. Until then the store has 0
   human verdicts and 0 `INFORMED_BY` edges, so the approve/reject part of the pitch has nothing real to show.
   After it lands: `export-static`, update README numbers that the test pins, merge.
2. **Real-key test of the in-browser agent** on the live site (only checked with a fake key so far).
3. **Repo About box** still needs the description and website link (Kartikeya, repo settings).
4. **Demo video** (1:40, script in the submission pack): record the Pages site at 1600x900, show one live
   agent run with the key blurred, follow the qs story, end on the benchmark. Unlisted or public on YouTube,
   checked signed out.
5. **Devpost submission**: text, statement, Built with list, 7 gallery images are ready in the submission
   pack. Submit by ~5 PM PST. If new libraries or UI change the story, the pack and gallery images must be
   updated too.

## 11. How to contribute

1. Branch from the latest `main` (`git checkout -b <you>/<topic>`). Never push to `main`.
2. `git pull origin main` often; other agents are also merging UI work. Check open PRs before restyling a
   panel someone else just changed.
3. Change `web/`, run `vexgraph export-static`, run every check, take before/after screenshots at 1440 and
   400 px.
4. Open a small, focused PR with what changed, why it helps judging, screenshots and check output.
5. Bugs you find but don't fix: open an issue with repro steps, or a PR with a failing test.

## 12. Hard rules

- **Never commit an API key**, `.env` or token. Never print one in logs or screenshots.
- **Never write to `data/graph`.** No `seed`, `scan`, `triage`, `review`, `bench/agent_run.py`.
- Keep the repo **public** with its topics through Dec 17; don't rename it.
- Don't loosen the CSP. Self-host assets.
- Don't change headline numbers without changing the data and the README together (the test will tell you).
- Don't use or alter the Relate or Neo4j logos, or imply Neo4j endorsement.
- Keep Cypher, Simulate and Agent one click from landing. Keep first load fast.
