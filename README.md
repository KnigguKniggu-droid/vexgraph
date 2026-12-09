# Faultline

**Your scanner says 543 vulnerabilities. Faultline shows which ones your code can actually reach, settles the rest with evidence, and exports the result as OpenVEX.**

Faultline puts your app's source files, its full dependency tree and every matching security advisory into one [Relate](https://relatedb.ai) graph. Deterministic rules and a Claude agent then walk that graph and record a decision for each advisory. Each decision is linked to the version it judged and to the file and line it rests on.

> **Judges start here**
> 1. `pip install -e .` (Python 3.10+, `git` on your PATH)
> 2. `faultline serve` and open http://127.0.0.1:8000. The committed store already holds three scanned OWASP projects.
> 3. Click any advisory in the **Inbox**: you'll see the chain that brings it in, the line of your code that imports it, and the recorded decision.
> 4. Open the **Cypher** tab. Every view is a query you can run yourself; writes are refused.
> 5. Optional: `export ANTHROPIC_API_KEY=...` and press **Run the triage agent**. Without a key, it replays the recorded run.

## Use case

Dependency scanners match versions against advisories. On the three demo projects that gives 543 advisories, and almost all of them are noise. A package might be installed only for the build. It might sit under a tool nobody imports. Or the advisory might name a function the app never calls. Teams either drown in that noise or mute it blindly.

The relationships that settle the question are the ones a flat list cannot hold:

- **source file → imports → package**: does our own code touch it, and which functions?
- **package → depends on → package**, as resolved in *this* lockfile: through which chain does the vulnerable version arrive?
- **advisory → affects → exact version** and **advisory → weakness (CWE)**: what is broken, and in which bug class?
- **decision → assesses → advisory, for → version, evidence → file:line**: who decided, on what proof, and is that proof still current?

Who it is for: a developer or security engineer who has to answer "can we ship with this?", and the coding agent that's about to add or bump a dependency.

## How it uses Relate

- **Mode: directory** (`data/graph/`).
- **Why this mode:** the web app writes to the store (scans, decisions), and Relate allows read-only processes beside a writer on a directory store but not on a single `.rl` file. So the MCP server can read the same graph while the UI is running. The directory is committed, so you can inspect it without running a scan.
- **What the graph models:**

```mermaid
graph LR
  P[Project] -- HAS_FILE --> F[SourceFile]
  F -- "IMPORTS {symbols, lines}" --> K[Package]
  P -- "DEPENDS_ON {project}" --> R[Release]
  R -- "DEPENDS_ON {project}" --> R
  P -- "INCLUDES {dev}" --> R
  R -- VERSION_OF --> K
  K -- MAINTAINED_BY --> M[Maintainer]
  V[Vuln + embedding] -- AFFECTS --> R
  V -- CLASSIFIED_AS --> W[Weakness / CWE]
  D[VexDecision] -- ASSESSES --> V
  D -- FOR --> P
  D -- FOR_VERSION --> R
  D -- "EVIDENCE {line}" --> F
  A[AgentRun] -- ABOUT --> P
```

Relate features this uses, all in-process from Python (`pip install relate-db`):

| Feature | Where |
|---|---|
| Variable-length traversals with relationship property filters (`(r)<-[:DEPENDS_ON*0..12 {project: $pid}]-(root)`) | dependency chains, reachability, fix plan (`faultline/queries.py`) |
| `shortestPath` | the risk graph and "why is this installed?" |
| `CREATE VECTOR INDEX` + `SEARCH ... VECTOR INDEX` combined with graph patterns in one query | "same bug class elsewhere", reuse of prior decisions (`faultline/vex.py`) |
| `CREATE FULLTEXT INDEX` + `SEARCH ... FULLTEXT INDEX` | search over advisories and packages |
| Transactions (`autocommit = False`, `commit`, `rollback`) | each decision and its evidence land atomically; **upgrade simulation** applies the change, measures it, then rolls back |
| `classify()` (plan a statement without running it) | the Cypher console and the agent's `read_cypher` tool only run statements Relate classifies as read-only |
| Uniqueness constraints and property indexes | `faultline/store.py` |
| Directory store with a concurrent read-only process | web app and MCP server at once |

## What it does

- **Scan** a public repo URL, a local folder, or just a lockfile. Supports `package-lock.json` (v2/v3) and pinned `requirements.txt`. Advisories come from the npm advisory database and from PyPI/OSV.
- **Map your code.** JS/TS and Python imports, plus the members your code touches on each import.
- **Triage funnel**, so you can see how each advisory was settled:
  - *Tier 1, rules:* dev-only packages, and packages that no source file imports, directly or through anything on the chains that install them.
  - *Tier 2, symbol check:* the advisory names functions, the package is imported directly, and none of those names appear anywhere in the source.
  - *Tier 3, Claude agent:* reads the chains, the call sites and similar past decisions, then records `affected`, `not_affected` (with an OpenVEX justification) or `under_investigation`, with file:line evidence.
  - Undecided always counts as open, never as safe. Evidence that does not check out downgrades a decision to `under_investigation`.
- **Living decisions.** A decision points at the exact version it judged. Bump the version and the decision goes stale by itself. No bookkeeping, it's one pattern match.
- **What-if upgrades.** It shows which advisories a bump clears and which decisions would go stale. This runs in a Relate transaction that is rolled back.
- **Safe upgrade plan:** the minimum bumps that clear everything still open or affected.
- **OpenVEX export** and a **CI gate** (`faultline check <project> --fail-on affected|open`, exit 1 on failure).
- **MCP server** for coding agents: `get_reachable_vulns`, `explain_path`, `get_vex_evidence`, `safe_upgrade_plan`, `simulate_upgrade`, `record_vex_decision` and more.

## Setup and run

### Prerequisites

Python 3.10 or newer and `git`. No database server and no signup: Relate runs inside the Python process.

### Install

```bash
git clone https://github.com/KnigguKniggu-droid/relate-hackathon
cd relate-hackathon
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

### Run to a first result

```bash
faultline serve                     # web UI on http://127.0.0.1:8000, using the committed store
faultline funnel owasp-pygoat       # the triage funnel as JSON
faultline check owasp-nodegoat      # CI gate: exit 1 if anything is affected
faultline simulate owasp-pygoat pyyaml 6.0.1   # what-if, rolled back
faultline openvex owasp-juice-shop > juice-shop.openvex.json
pytest -q                           # tests run against the committed store
```

Scan your own project:

```bash
faultline scan https://github.com/owner/repo      # clones it, scans lockfile + source, runs tiers 1 and 2
faultline scan ./path/to/project
faultline scan ./package-lock.json --name my-app  # lockfile only: no code reachability
```

### The Claude agent (optional, needs your own key)

- **Provider and model:** Anthropic, `claude-opus-5-5` (override with `FAULTLINE_MODEL`).
- **Where the key goes:** the environment variable `ANTHROPIC_API_KEY` in the shell where you start `faultline serve` (or sign in once with `ant auth login`). Never commit it.
- **Without a key:** everything except live agent runs works. The **Run the triage agent** button replays the recorded run stored in the graph and labels it as recorded.

```bash
export ANTHROPIC_API_KEY=...        # Windows PowerShell: $env:ANTHROPIC_API_KEY="..."
faultline triage owasp-pygoat -n 8  # tier 3 on the open advisories, decisions written to the graph
faultline ask owasp-juice-shop "Which critical advisory does our code actually call, and where?"
```

### Use it from a coding agent (MCP)

```json
{ "mcpServers": { "faultline": { "command": "faultline", "args": ["mcp"] } } }
```

Then ask your agent, for example, "Can I ignore GHSA-8q59-q68h-6hv4 in owasp-pygoat?" It calls `get_vex_evidence` and `explain_path`, and gets the decision, the chain and the line of code. If the web app is running, the MCP server opens the store read-only.

## Where the data lives

- **Relate store:** `data/graph/` (directory mode), committed. It holds 3 projects, 2,131 releases, 497 advisories, 388 source files and every decision. Open it read-only from Python with `relate.connect("data/graph", read_only=True)`.
- Rebuilt on demand and not committed: `data/repos/` (shallow clones) and `data/cache/` (registry responses).
- Demo projects: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat), [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) and [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat). These are deliberately vulnerable training apps, which makes them good ground truth.

## Limits

- Reachability is static: regex import scanning plus member access on the imported name. Dynamic `require`, re-exports and framework magic can hide a use. A package can also be reached through a package that is not in the lockfile. That's why tier 1 and 2 decisions are marked `medium` confidence and keep their reasoning in `impact_statement`.
- Tier 2 only fires when the vulnerable package is imported directly and no other imported package depends on it. Even then, a library can call the vulnerable function internally.
- Python dependency trees come from PyPI metadata. Dependencies that `requirements.txt` does not pin are resolved to the newest matching release and marked `inferred`.
- Text embeddings are an offline hashing model (no download, no key). They are lexical, not deeply semantic, and the CWE edges carry the semantic grouping.
- npm advisories give a vulnerable range, not a fixed version. The upgrade plan reads the fix from the range's upper bound when there is one.

## Built with

[Relate](https://relatedb.ai) (Apache-2.0), FastAPI, Uvicorn, httpx, packaging, node-semver, the MCP Python SDK, the Anthropic Python SDK, and Cytoscape.js (MIT, vendored in `web/vendor/`). Data comes from the npm registry and advisory database, PyPI's JSON API and the OSV export. Fonts are Archivo and JetBrains Mono, from Google Fonts.

**AI disclosure:** this project was built with substantial help from Claude (Anthropic) as a coding assistant. At runtime, the optional triage agent calls Claude through the Anthropic API.

## License

MIT, see [LICENSE](LICENSE).
