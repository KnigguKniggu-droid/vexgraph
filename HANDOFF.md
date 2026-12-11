# Handoff: everything about Vexgraph

For a new teammate and their coding agent. It covers the history, the decisions and why they were made,
the rules that bit us, and where the work stands now. Read all of it before changing anything. The README
is the pitch for judges; this file is the context behind it.

Snapshot: main at PR 17, Friday Dec 11 2026, early morning CST.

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

## 2. The product

**Pitch:** "Your scanner says 543 vulnerabilities. Vexgraph shows which ones your code can actually reach,
settles the noise with evidence, and exports the result as OpenVEX."

One Relate graph holds an app's source files (with imports and line numbers), its full resolved dependency
tree, and every matching advisory. A funnel then decides each advisory:

1. **Tier 1 rules (no AI):** dev-only packages, test/build tooling, packages no source file reaches. Packages
   a framework loads by name (Django `INSTALLED_APPS`, Express view engine) count as used.
2. **Tier 2 symbol pre-screen:** flags advisories whose named functions never appear in code, but never
   clears them (a library can call them internally).
3. **Tier 3 Claude agent** (16 read-only graph tools, all Cypher): proposes affected / not_affected /
   under_investigation with file:line evidence.
4. **Skeptic agent** attacks every not_affected, looking for a caller, middleware or untrusted input. Both
   sides are stored as `Argument` nodes. A sustained objection reopens the advisory.
5. **Human review** (`vexgraph review`): approve, or reject with a reason. `triage --learn` re-decides the
   nearest advisories and links new decisions to the verdicts with `INFORMED_BY`.

Around that: decisions are linked to the exact version they judged and **go stale automatically** when the
version changes; `vexgraph verify` re-checks every file:line receipt and a bad citation **fails closed**
to under_investigation; what-if upgrades run in a **rolled-back Relate transaction**; a safe upgrade plan;
**OpenVEX** export (validates against the official 0.2.0 schema); `vexgraph check` CI gate (with
`--baseline` to fail only on new risk; `examples/vexgraph-gate.yml`); an **install guard** Claude Code hook
that blocks known-bad versions and hallucinated package names (slopsquatting) across npm/pnpm/yarn/bun/pip/
uv/poetry/npx/uvx/dlx; an **MCP server**; a Claude Code skill (`.claude/skills/vexgraph`); and the
**GitHub Pages demo** that runs real Relate WASM on the whole graph with a live in-tab agent.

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
| 15 | This handoff (first version) and CLAUDE.md |
| 16 | Panel overhaul (`ui.js`: icons, command bar, timeline funnel, detail cards, syntax-highlighted Cypher, data-tool tables, empty/loading states) and the "ember sea" WebGL particle field (`flowwave.js`) that surges on queries |
| 17 | Detail cards on deep links |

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

Current tokens: stage warm black `#0b0809` with a light behind the graph; fault red `#ff4b2b`; paper
`#f4efe8`; glass panels radius 18; Archivo 900 at `font-stretch` 62% for display, JetBrains Mono for code.
3D is default on desktop with WebGL, 2D elsewhere, choice remembered. Hero folds to its shortcut row once
you explore.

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

1. **Human review run (Kartikeya, on his PC):** `RUNBOOK.md`: `vexgraph review` on the 22 proposals, then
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
