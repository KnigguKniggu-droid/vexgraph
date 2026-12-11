# Handoff: working on Vexgraph

For anyone joining the project (and their coding agent). Read this before you change anything.

## What it is

Vexgraph answers "which of my vulnerable dependencies can my code actually reach?" It loads an app's
source files, its full dependency tree and every matching advisory into one [Relate](https://relatedb.ai)
graph, then rules plus a Claude agent (with a skeptic agent) record a decision per advisory and export
OpenVEX. The README is the pitch and the judge's guide; start there.

- Live demo (GitHub Pages, served from `docs/` on `main`): https://kniggukniggu-droid.github.io/vexgraph/
- Entry for the **Relate by Neo4j Hackathon**. Deadline: **Friday Dec 11 2026, 8:00 PM CST (6:00 PM PST)**.
  Anything not merged and live on Pages well before then does not count. Last-hour changes are a risk to
  the whole entry: after about 5 PM CST, only fix bugs.
- Judging (points): Relate and connected context 30, Functionality and completeness 25, Usefulness 20,
  Documentation and reproducibility 15, Creativity 10. Judges clone, run and explore without asking us
  anything, so a broken first impression costs more than a missing feature.

## Architecture in one screen

| Path | What it is | Rule |
|---|---|---|
| `vexgraph/` | Python package and CLI (`vexgraph serve`, `scan`, `triage`, `review`, `check`, `guard`, `export-static`, ...) | FastAPI server in `server.py`, Cypher in `queries.py` |
| `data/graph/` | The committed Relate directory store: 3 OWASP projects, 6,255 nodes, and the paid Opus agent run | **Never reseed, rescan or rewrite it.** `vexgraph seed` would wipe the agent run, which cost real money and can't be redone before the deadline. Keep `data/graph/.relate.lock` and `wal/.relate.lock` committed. CI fails if anything changes it. |
| `web/` | The UI source: `index.html`, `style.css`, `app.js` (2D cytoscape + all tabs), `graph3d.js` (3D graph), `tour.js` (intro, motion), `relate-live.js` + `relate-worker.js` (Relate WASM), `browser-agent.js` (in-tab Claude agent), `vendor/` | **Edit here, not in `docs/`.** |
| `docs/` | GitHub Pages build, generated | Rebuild with `vexgraph export-static` after any change in `web/` or the store, and commit both. Never hand-edit. |
| `vexgraph/static_export.py` | Builds `docs/`, and **generates the Pages Content-Security-Policy** in `pages_csp()` | The CSP protects the judge's API key in the Agent tab. Any new host (font, CDN, API) must be added there, and only if it can't be self-hosted. `server.py` has its own CSP for `vexgraph serve`. |
| `tests/` | pytest suite, plus `wasm_check.mjs` and `agent_tools_check.mjs` (Node) | Every README number is recomputed from the store by `test_readme_numbers.py`, and every Cypher query in the docs is run by `test_doc_cypher.py`. |
| `bench/` | Benchmark (`run.py` prints the table, `agent_run.py` was the paid run) | Don't run `agent_run.py`. |
| `.claude/skills/vexgraph`, `.mcp.json` | Agent skill and MCP config judges can use | |

Front-end rules that bit us before:

- **Self-host every asset.** Scripts, workers and WASM must be `'self'` (CSP `script-src 'self'`). No CDN
  script tags. The only outside hosts allowed are Google Fonts (`fonts.googleapis.com` for CSS,
  `fonts.gstatic.com` for font files) and `api.anthropic.com`. Note `font-src` has no `'self'`: add it in
  `pages_csp()` if you self-host a font.
- `web/index.html` must keep exactly one viewport meta tag and the `cytoscape.min.js` script tag, or
  `export-static` refuses to run (it injects the CSP and a hashed inline flag there).
- Asset links carry `?v=` tags (`style.css?v=20261211b`): bump them whenever CSS or JS changes, or judges
  see a cached old version.
- After merging anything into `style.css`, check the `{` and `}` counts match. A dropped `}` once hid every
  desktop style.
- Respect `prefers-reduced-motion` for any new animation, and keep the graph usable at 60 fps on a laptop.
- The scroll-pinned hero idea was rejected: judges must reach Cypher, Simulate and Agent within one click.

## Run it

```
pip install -e ".[dev]"     # Python 3.10+, git on PATH
vexgraph serve              # http://127.0.0.1:8000, reads data/graph
```

For the Pages version: `vexgraph export-static` (writes `docs/`), then
`python -m http.server 8080 -d docs` and open http://localhost:8080.

## Check it (what CI runs, in order)

```
pytest -q
python bench/run.py
node tests/wasm_check.mjs docs        # Node 22: Pages snapshot rebuilds in Relate WASM, answers like the server
node tests/agent_tools_check.mjs      # the in-browser agent's tools work on that graph
git status --porcelain data/graph     # must print nothing
```

CI (`.github/workflows/ci.yml`, "cold-clone check") runs all of this on every push and PR.

Browser check for any UI change (Playwright or a real browser, against `docs/` served locally):

- Widths 1440, 1100, 960, 800, 700, 560 and 400 px. At each, `document.documentElement.scrollWidth` must
  equal the viewport width (no sideways scroll).
- Wait about 7 seconds before a screenshot (load-in animations).
- Open the browser console: zero CSP violations, zero errors.
- Click through every tab: Vulnerabilities, Detail, Cypher (run an example query; results light up the 3D
  graph), Simulate, Agent (without a key it shows the recorded run; a fake key must give a clean 401).
- Open a deep link, e.g. `?project=owasp-nodegoat&vuln=GHSA-hrpp-h998-j3pp`.

## Current UI state and who is working where

- PR 11 "the graph is the stage": warm black `#0b0809`, glass side panels (radius 18), Archivo 900
  condensed captions, fault red `#ff4b2b`, paper `#f4efe8`, JetBrains Mono.
- PR 14: 3D risk graph (`graph3d.js`, vendored 3d-force-graph); query results and advisory chains light up
  as paths.
- **In flight (Dec 10-11):** another session is overhauling every panel outside the graph (header, tabs,
  advisory list, funnel, Cypher editor with syntax highlighting, result tables, empty and loading states)
  and adding a "Flow Wave" glowing particle sea behind the graph that reacts to queries. It touches
  `web/style.css`, `web/app.js`, `web/index.html`, `web/tour.js`, `web/graph3d.js` and `docs/`.
  To avoid conflicts: `git pull origin main` before you start and often, work on your own branch, keep PRs
  small and focused, and if you need to restyle a panel it is changing, check the open PRs first.

## How to contribute

1. Branch from the latest `main` (`git checkout -b <you>/<topic>`). Never push to `main` directly.
2. Change `web/`, run `vexgraph export-static`, run the checks above, take before/after screenshots.
3. Open a PR with what changed, the screenshots, and the check output. Small PRs merge faster.
4. A bug or weakness you find but don't fix: open a GitHub issue (or a PR that adds a failing test).

## Open items

- `RUNBOOK.md`: a person still needs to record a real human review of the 22 agent proposals
  (`vexgraph review`, then `triage --learn`). That run writes to `data/graph` on purpose; only Kartikeya
  runs it, on his machine.
- The live browser agent has only been checked with a fake key (clean 401). A real-key run is untested.

## Hard rules

- **Never commit an API key**, `.env` file or token, not even in a test. Judges bring their own keys:
  the Agent tab takes the key in the browser tab only, and the CLI reads `ANTHROPIC_API_KEY` from the
  environment. Default model is `claude-sonnet-5-5`.
- The repo stays **public** through Dec 17, with GitHub topics `relate` and `relate-neo4j-hackathon`.
  Don't rename or move it.
- Don't touch `data/graph` (see above), and don't loosen the CSP.
- Don't modify the Relate logo or imply Neo4j endorsement (hackathon rules).
- Disclose any new third-party library in the README's "Built with" section, with its license file in
  `web/vendor/`.
