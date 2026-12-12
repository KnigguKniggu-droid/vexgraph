# Vexgraph

**Your scanner says 543 vulnerabilities. Vexgraph shows which ones your code can actually reach, settles the noise with evidence, and exports the result as OpenVEX.** On the three demo apps its rules close 228 of the 543 with no AI. On our 31-case hand-labelled benchmark, rules plus a Claude agent and a skeptic agent clear 19 of 21 noise advisories, keep all 10 real ones open and make no wrong "safe" call, for $1.89 of API usage.

Vexgraph puts your app's source files, its full dependency tree and every matching security advisory into one [Relate](https://relatedb.ai) graph. Deterministic rules and a Claude agent then walk that graph and record a decision for each advisory. Each decision is linked to the version it judged and to the file and line it rests on.

**Where each judging criterion is answered**

| Criterion | Where to look |
|---|---|
| Relate and connected context (30) | The [live demo](https://kniggukniggu-droid.github.io/vexgraph/app.html): its Cypher tab is Relate WASM on the whole graph. [How it uses Relate](#how-it-uses-relate) lists every Relate feature used and why the graph matters. |
| Functionality and completeness (25) | Steps 0 to 6 below. Every agent tool call shows the Cypher it ran, and `vexgraph check`, `guard`, `verify`, `openvex` and `sarif` all run from the CLI. |
| Usefulness (20) | [Use case](#use-case), [the benchmark](#does-it-work-a-benchmark) (19 of 21 noise advisories cleared, 0 wrong "safe" calls) the install guard, which blocks hallucinated package names, and [Code Scanning alerts](#alerts-in-github-code-scanning-sarif) on the exact import line. |
| Documentation and reproducibility (15) | This README and [Questions judges ask](#questions-judges-ask). The numbers in this README are recomputed from the store by `tests/test_readme_numbers.py`. |
| Creativity (10) | An agent and a skeptic argue each call in the graph itself, and earlier rejected calls are found by vector search before the next decision. See [Why a graph](#why-a-graph). |

> **Judges start here**
> Two-minute visual overview (the site opens on it): **https://kniggukniggu-droid.github.io/vexgraph/**
>
> 0. No install: **https://kniggukniggu-droid.github.io/vexgraph/app.html** (Chrome or Edge recommended) runs the same UI, and its Cypher tab runs **real Relate (WASM 1.6.0) in your browser** on the whole graph: 6,255 nodes, 15,395 relationships, loaded in about 2 seconds. Type any read-only query, vector and full-text `SEARCH` included.
> 1. `python3 -m venv .venv && source .venv/bin/activate && pip install -e .` (Python 3.10+, `git` on your PATH; on a Mac, `python3 --version` must not be the built-in 3.9, see [Prerequisites](#prerequisites))
> 2. `vexgraph serve` and open http://127.0.0.1:8000. The committed store already holds three scanned OWASP projects, and the page opens on the clearest story in it.
> 3. Click any advisory in the **Vulnerabilities** tab: you'll see the chain that brings it in, the line of your code that imports it, and the recorded decision.
> 4. Open the **Cypher** tab. Every view is a query you can run yourself; writes are refused.
> 5. Optional, the live agent: on the Pages demo, open the **Agent** tab, paste your Anthropic key into the box and press **Run the triage agent**. Claude runs from your tab, and every tool call it makes is Cypher on the Relate graph in your browser; the decisions it records land in that in-browser graph (see them in the Cypher tab). Locally: `export ANTHROPIC_API_KEY=...` and the same button. Without a key, both show the recorded run.
> 6. `python bench/run.py` prints the benchmark table below from the committed store.
>
> Every advisory has its own link: open one and press **copy link to this**, e.g. [the qs trap in NodeGoat](https://kniggukniggu-droid.github.io/vexgraph/app.html?project=owasp-nodegoat&vuln=GHSA-hrpp-h998-j3pp).

**One workflow:** settle each advisory once, in the UI or by letting the agent propose and a person approve, then enforce it everywhere: `vexgraph check` fails CI on anything affected (or only on what is new since a baseline; copy [examples/vexgraph-gate.yml](examples/vexgraph-gate.yml) into your repo), the OpenVEX export feeds your scanner, `vexgraph sarif` turns the same decisions into GitHub Code Scanning alerts, and Claude Code reads the same decisions over MCP while the install guard stops it adding known-bad versions or packages that don't exist.

One Relate store does four jobs in that loop:

```mermaid
flowchart LR
  SRC["Your source files<br/>(imports, lines)"] --> G
  DEP["Lockfile<br/>(full dependency tree)"] --> G
  ADV["Advisories<br/>(npm, PyPI)"] --> G
  G[("One Relate graph<br/>6,255 nodes")]
  G -- "variable-length paths" --> R1["1 Reachability:<br/>does our code reach it?"]
  G -- "begin / rollback" --> R2["2 What-if upgrade:<br/>what clears, what goes stale"]
  G -- "vector SEARCH" --> R3["3 Memory:<br/>prior and rejected decisions"]
  G -- "read-only Cypher tools" --> R4["4 Claude agent + skeptic"]
  R1 & R2 & R3 & R4 --> D["VEX decisions,<br/>stored back in the graph"]
  D --> OUT["vexgraph check (CI) · OpenVEX · MCP · install guard"]
```

## Does it work? A benchmark

We hand-labelled 31 advisories across the three apps by reading their source ([`bench/labels.json`](bench/labels.json), each with the file:line it rests on). 10 are really exploitable, 11 are imported but the vulnerable function is never used, and 10 are unreachable. "Silently wrong not_affected" is the failure that matters: an advisory marked safe that isn't, which nobody looks at again. The set is small and we labelled it ourselves, so read it as a sanity check, not a leaderboard.

| Strategy | Silently wrong not_affected | Affected kept open | Noise cleared | Precision of clears |
|---|---|---|---|---|
| version match (Dependabot-style) | 0 | 10/10 | 0/21 | n/a (clears nothing) |
| direct-import check only | 1 | 9/10 | 11/21 | 0.92 |
| Vexgraph rules (tiers 1-2) | 0 | 10/10 | 9/21 | 1.0 |
| Claude agent + skeptic, on what rules left open | 0 | 10/10 | 10/12 | 1.0 |
| Full pipeline (rules, then agent) | 0 | 10/10 | 19/21 | 1.0 |

direct-import check only wrongly cleared: qs GHSA-hrpp-h998-j3pp

- The direct-import shortcut clears qs in NodeGoat because no file `require`s it. But Express parses every query string with `qs.parse(str, {allowPrototypes: true})` (express 4.16.4, `lib/utils.js:291`), so attacker input reaches the prototype-pollution bug. Vexgraph follows the dependency chain from Express and keeps the advisory open.
- Packages loaded by name count too. PyGoat never `import`s django-allauth; Django loads it from `INSTALLED_APPS`. Vexgraph treats string-named direct dependencies as used, so allauth advisories stay open until someone checks which providers are enabled (the SAML advisory in the set is labelled not affected: only the Google provider is on).
- The rules only clear what they can prove from the graph: dev-only, build tooling, no code path. The 11 "imported but safe" cases need someone to read the call sites, which is the agent's job (the agent column scores only those, after the skeptic).
- One "unreachable" case stays open on purpose: Juice Shop's tar arrives through sqlite3, which Sequelize loads at runtime from `dialect: 'sqlite'`. tar is only used when sqlite3 installs, but the graph can't prove that, so the rules leave it for the agent.
- **The agent run** (committed in the store, `claude-opus-5-5`, 10 December 2026): the agent got the 22 advisory ids the rules left open, never the labels. It called 8 of the 10 real vulnerabilities affected, including the qs trap, and kept the other 2 (marked's sanitizer bypasses in NodeGoat) under investigation, so none was cleared. It proposed not_affected on 10 of the 12 safe ones. The skeptic agent attacked each of those 10 and found no counter-evidence, so all stand as proposals awaiting a human. Every one cites a file and line that `vexgraph verify` re-checks.
- **A second check, not a sign-off:** on 11 December a separate Claude Opus 5.5 audit pass re-read all 22 proposals against the full stored source (the store now holds every source file, not only the ones the agent could see). It agrees with 19. It disagrees with 3, all under-investigation calls in NodeGoat: the two marked advisories, because `app/routes/memos.js` stores a user memo unsanitized and renders it where `marked` is exposed (likely affected), and swig, because every `res.render` now in the store uses a fixed template name (likely not affected). Each verdict and its reason is stored on the decision (`audit`, `audit_reason`, `audit_by`), shown in the Detail tab and in `vexgraph review`. It is evidence for the person reviewing, never an approval: the 22 stay *proposed* until a person signs.
- **The two safe ones it left open:** swig's file-read advisory in NodeGoat (it needs attacker control of a template path, and the agent would not rule that out without reading the templates) and Pillow GHSA-9v9v in PyGoat (the trigger depends on the lab's Docker image, and Dockerfiles aren't in the graph). Under investigation is the right answer when the evidence isn't there.
- **Cost:** 3 agent runs plus 10 skeptic reviews, 191 tool calls, $1.89 with prompt caching (each run stores its token counts). The default model for your own key is `claude-sonnet-5-5`, about half that.
- Tests (`tests/test_graph.py::test_benchmark_rules_never_silently_wrong` and friends) keep these claims true for the committed store. The labels are ours and the set is small, so treat 1.0 precision as "no counter-example found in 31 cases", not a general accuracy figure.

## On real apps, without a key

Rules only, no LLM: tiers 1 and 2 on ten popular open-source apps, scanned on 9 December 2026 ([`bench/survey.py`](bench/survey.py), results in [`bench/survey.json`](bench/survey.json)). Where a codebase is too large for the file cap, the reachability rules switch off and only dev-only packages are cleared, because "no file imports it" proves nothing about files we didn't read.

| App | Packages | Advisories | Cleared by rules | Pre-screened, still open | Open |
|---|---|---|---|---|---|
| [Uptime Kuma](https://github.com/louislam/uptime-kuma) | 1182 | 41 | 8 | 4 | 29 |
| [Node-RED](https://github.com/node-red/node-red) | 938 | 31 | 3 | 0 | 28 |
| [Jitsi Meet](https://github.com/jitsi/jitsi-meet) | 1700 | 112 | 39 | 1 | 72 |
| [Insomnia](https://github.com/Kong/insomnia) | 1853 | 141 | 27 | 1 | 113 |
| [Wekan](https://github.com/wekan/wekan) (code scan capped: reachability rules off) | 1134 | 0 | 0 | 0 | 0 |
| [Bitwarden clients](https://github.com/bitwarden/clients) (code scan capped: reachability rules off) | 2730 | 138 | 105 | 0 | 33 |
| [NetBox](https://github.com/netbox-community/netbox) | 93 | 1 | 1 | 0 | 0 |
| [Healthchecks](https://github.com/healthchecks/healthchecks) | 29 | 0 | 0 | 0 | 0 |
| [SearXNG](https://github.com/searxng/searxng) | 35 | 0 | 0 | 0 | 0 |
| [changedetection.io](https://github.com/dgtlmoon/changedetection.io) | 176 | 0 | 0 | 0 | 0 |

183 of 464 advisories (39%) cleared by rules alone.

Most of what the rules clear is dev and build tooling. Zero rows are real results, not misses: Wekan's 1,134 exact versions were re-sent to npm's bulk advisory endpoint, which returns nothing for them (the same call returns advisories for a known-bad version such as lodash 4.17.11), and the Python apps pin current releases.

## What the research says

Most scanner findings are noise, and the reasons are the ones Vexgraph's tiers check:

- 68% of npm package-level vulnerability impacts are unreachable from the depending code ([VulTracer, NDSS 2026](https://www.ndss-symposium.org/wp-content/uploads/2026-f1902-paper.pdf)).
- In npm projects, 98.1% of vulnerable dependencies were dev dependencies ([Latendresse et al., ASE 2022](https://arxiv.org/pdf/2207.14711)).
- Call-graph analysis finds under 1% of Maven packages actually reach the vulnerable code ([Mir et al., SANER 2023](https://arxiv.org/pdf/2301.07972)).
- A judge agent checking an analyst agent added 15 points of accuracy on vulnerability assessment ([SCARVA, preprint](https://arxiv.org/pdf/2611.26131)), which is why Vexgraph runs a skeptic over every agent decision and still asks a human to approve it.

## Why a graph

One question decides most advisories: *does any file of ours import the vulnerable package, or anything on any chain that installs it?* In Vexgraph that is one pattern match: from each package our code imports, a breadth-first search down the project's own dependency edges to the vulnerable release:

```cypher
MATCH (p:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln {id: $vid})
MATCH (p)-[:HAS_FILE]->(f:SourceFile)-[i:IMPORTS]->(:Package)<-[:VERSION_OF]-(a:Release)<-[:INCLUDES]-(p)
MATCH ANY SHORTEST (a)-[:DEPENDS_ON {project: $pid}]->{0,12}(r)
RETURN DISTINCT a.name AS via, f.path, i.lines
```

`ANY SHORTEST` matters: lockfiles are full of diamonds, so the number of distinct paths grows exponentially with depth. A plain `[:DEPENDS_ON*0..12]` enumerates all of them (48 s for one answer on a dense 12-level test graph); the path selector stops at the first (0.2 s).

In tables plus grep that is a recursive join over a per-project edge list, repeated for every advisory, joined to an import index. Two more things fall out of the graph for free: a decision that points at the release it judged goes stale the moment the lockfile moves (`NOT (p)-[:INCLUDES]->(r)`), and an upgrade can be applied, measured and rolled back inside one Relate transaction.

## Use case

Dependency scanners match versions against advisories. On the three demo projects that gives 543 advisories, and a large share of them are noise. A package might be installed only for the build. It might sit under a tool nobody imports. Or the advisory might name a function the app never calls. Teams either drown in that noise or mute it blindly.

The relationships that settle the question are the ones a flat list cannot hold:

- **source file → imports → package**: does our own code touch it, and which functions?
- **package → depends on → package**, as resolved in *this* lockfile: through which chain does the vulnerable version arrive?
- **advisory → affects → exact version** and **advisory → weakness (CWE)**: what is broken, and in which bug class?
- **decision → assesses → advisory, for → version, evidence → file:line**: who decided, on what proof, and is that proof still current?

Who it is for: a developer or security engineer who has to answer "can we ship with this?", and the coding agent that's about to add or bump a dependency.

This is an idea from Relate's own idea list, built out. [Dependency Radar](https://github.com/jexp/relate-ideas/blob/main/Project/dependency-radar.md) asks for lockfiles as a graph where one query says whether you're exposed and through which path, "guilt by reachability" instead of guilt by transitivity. [The Judgment Ledger](https://github.com/jexp/relate-ideas/blob/main/Project/the-judgment-ledger.md) asks for every model call stored as a node on the data it judged, with provenance. [Transitive Dependency Networks](https://github.com/jexp/relate-ideas/blob/main/Project/transitive-dependency-networks.md) reads the same dependency graph as structure. Vexgraph combines all three: reachability from your own source files, and an auditable ledger of rule, agent, skeptic and human decisions on top of it.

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
  D -- "INFORMED_BY {score}" --> D
  G[Argument] -- ABOUT --> D
  G -- CITES --> F
  A[AgentRun] -- ABOUT --> P
```

Relate features this uses, all in-process from Python (`pip install relate-db`):

| Feature | Where |
|---|---|
| GQL path selectors with relationship property filters (`SHORTEST 5 (p)-[:DEPENDS_ON {project: $pid}]->{1,13}(r)`, `ANY SHORTEST`) | dependency chains, reachability, fix plan, blast radius (`vexgraph/queries.py`) |
| `shortestPath` | the risk graph and "why is this installed?" |
| `CREATE VECTOR INDEX` + `SEARCH ... VECTOR INDEX` combined with graph patterns in one query | "same bug class elsewhere", reuse of prior decisions (`vexgraph/vex.py`) |
| `CREATE FULLTEXT INDEX` + `SEARCH ... FULLTEXT INDEX` | search over advisories and packages |
| Transactions (`autocommit = False`, `commit`, `rollback`) | each decision and its evidence land atomically; **upgrade simulation** applies the change, measures it, then rolls back |
| `classify()` (plan a statement without running it) | the Cypher console and the agent's `read_cypher` tool only run statements Relate classifies as read-only |
| Uniqueness constraints and property indexes | `vexgraph/store.py` |
| Directory store with a concurrent read-only process | web app and MCP server at once |
| Relate WASM (`@relate/relate-wasm` 1.6.0) in a Web Worker: `execute(..., {readOnly: true})`, `classify()`, `begin()`/`rollback()` | the GitHub Pages demo rebuilds the committed graph in the browser and answers any read-only Cypher, shows Relate's query plan, runs the what-if upgrade inside a rolled-back transaction, and serves the browser agent's tools; CI checks every example query and two upgrades against the server's answers (`tests/wasm_check.mjs`, `tests/agent_tools_check.mjs`), and `tests/test_parity.py` checks that all 12 presets on all 3 projects return the same rows in Relate WASM and native relate-db |

**Speed, measured on the committed graph (6,255 nodes, 15,395 relationships):** the 12 Cypher presets, run 20 times on each of the 3 projects, answer in p50 2.1 ms / p95 9.9 ms on native relate-db and p50 3.9 ms / p95 24.2 ms in Relate WASM in Node. The what-if upgrade (begin, re-match, rollback) takes 4 ms native and 9 ms in WASM. Reproduce with `python bench/latency.py` and `node bench/latency.mjs`. These numbers come from a cloud container, so your machine will differ.

## What it does

- **Scan** a public repo URL, a local folder, or just a lockfile. Supports `package-lock.json` (v2/v3) and pinned `requirements.txt`. Advisories come from the npm advisory database and from PyPI/OSV.
- **Map your code.** JS/TS and Python imports, plus the members your code touches on each import.
- **Triage funnel**, so you can see how each advisory was settled:
  - *Tier 1, rules:* dev-only packages; packages used only by tests or build tooling (Gruntfile, `*.config.js`); and packages that no source file imports, directly or through anything on the chains that install them. A direct dependency named in a string (Django `INSTALLED_APPS`, Express `view engine`) counts as imported.
  - *Tier 2, symbol pre-screen:* the advisory names functions and none of them appear in the source. This is a hint, not a verdict, so the advisory stays open (`under_investigation`, low confidence) for the agent or a person.
  - Rule decisions are re-checked on every scan. One that no longer holds is retracted and the advisory goes back to the inbox.
  - *Tier 3, Claude agent:* reads the chains, the call sites and similar past decisions, then records `affected`, `not_affected` (with an OpenVEX justification) or `under_investigation`, with file:line evidence. Its decisions start as **proposed**.
  - *The skeptic:* a second agent takes every `not_affected` proposal and tries to disprove it: a caller, middleware, untrusted input, a config file that loads the package by name. Both sides are stored as `Argument` nodes citing files and lines. A sustained objection (with a citation that checks out) reopens the advisory.
  - *The ledger:* each agent decision gets `INFORMED_BY {score}` edges to the earlier decisions the vector search showed it, so "which calls rest on a decision someone later rejected?" is one query. The Cypher tab has "who settled what" and "AI safe calls nobody signed off" built in. (The committed benchmark run predates these edges.)
  - *Your review:* Approve or Reject each proposal in the UI. A rejection needs a reason; the advisory reopens, and the next agent run reads that reason through `prior_decisions`.
  - The model's authority is bounded. The rules decide first, and the agent only sees what they leave open. Undecided always counts as open, never as safe. A `not_affected` whose file:line evidence does not check out against the stored source drops to `under_investigation` (`test_bad_evidence_fails_closed`), the skeptic can refute it, and its calls stay marked *proposed* until a person approves them. Until then `vexgraph check` and the OpenVEX export treat a proposed `not_affected` as `under_investigation` (`test_unreviewed_agent_safe_call_is_not_enforced`), so an unreviewed "safe" call never silences an alert; this holds for the 10 the committed agent run proposed, and for anything an agent records over MCP.
- **Living decisions.** A decision points at the exact version it judged. Bump the version and the decision goes stale by itself. No bookkeeping, it's one pattern match.
- **What-if upgrades.** It shows which advisories a bump clears and which decisions would go stale. This runs in a Relate transaction that is rolled back.
- **Safe upgrade plan:** the minimum bumps that clear everything still open or affected.
- **OpenVEX export**, valid against the official OpenVEX 0.2.0 JSON schema (`tests/test_openvex_schema.py` checks all three projects), and a **CI gate** (`vexgraph check <project> --fail-on affected|open` lists each failing advisory, exits 1 on failure and 2 if it could not run, such as an unknown project id or an unreadable baseline).
- **SARIF for GitHub Code Scanning** (`vexgraph sarif`): one alert per advisory on the line that imports the package that brings it in, with VEX `not_affected` calls carried as suppressions with their justification; valid against the official SARIF 2.1.0 schema (`tests/test_sarif.py`). [More below](#alerts-in-github-code-scanning-sarif).
- **Install guard** for coding agents: a Claude Code hook that blocks `npm install` / `pip install` of packages the registry has never heard of (hallucinated names, the slopsquatting risk) or of versions with known high or critical advisories, and asks you first when a name is one letter off a package your project already uses.
- **MCP server** for coding agents: `get_reachable_vulns`, `explain_path`, `get_vex_evidence`, `safe_upgrade_plan`, `simulate_upgrade`, `verify_receipts`, `record_vex_decision` and more. The server opens the store read-only; start it as `vexgraph mcp --write` to let the agent record proposals. Approving or rejecting agent proposals is deliberately not an MCP tool: that stays with a person.

## Questions judges ask

- **Is the browser demo live or a recording?** Live. The Cypher tab, "Show plan", the what-if upgrade and the Agent tab all run against Relate WASM 1.6.0 in a worker in your tab, on a graph rebuilt from `docs/data/graph.json`. The only recorded parts are the decisions already in the store (the committed Opus run) and the agent trace you see when no key is given. Cypher results and the what-if show how many ms Relate took.
- **Can I break it?** Try. The browser opens Relate with `readOnly: true`, so `CREATE` and `DELETE` are refused by Relate itself. The what-if upgrade writes inside `begin()` and is rolled back; the page re-counts afterwards to prove it. The only writes are the agent's decisions, which go to your tab's copy of the graph and vanish on reload.
- **Do I need a key?** No for everything except running the agent. With a key, a run on Sonnet 5.5 costs a few cents; the page shows the token count and cost as it goes. The key stays in the tab's memory and goes only to api.anthropic.com.
- **How do I check the numbers?** `python bench/run.py` recomputes the benchmark from the store; the labels and their sources are in `bench/labels.json`. CI reruns every example query in WASM and checks it against the Python server (`tests/wasm_check.mjs`).
- **Where is Relate doing real work, not just storing rows?** Variable-length paths for the dependency chains, vector and full-text `SEARCH` for similar advisories, `classify()` for the plan view, transactions for the what-if, and the decision ledger: the skeptic's `Argument` nodes, and `INFORMED_BY` edges whenever the agent builds on an earlier decision it read. See [How it uses Relate](#how-it-uses-relate).
- **Can a coding agent use it?** Yes: `.mcp.json` registers both `vexgraph mcp` and Relate's own read-only MCP server, and `.claude/skills/vexgraph` teaches the queries.

## Setup and run

### Prerequisites

Python 3.10 or newer (checked on 3.12, 3.14 and 3.15) and `git`. No database server and no signup: Relate runs inside the Python process.

On macOS there is no `python` command, and `/usr/bin/python3` is Apple's 3.9: with it, `pip install -e .` fails with a confusing "setup.py not found" error. Check `python3 --version`; if it says 3.9, install a newer one (`brew install python@3.12`, then use `python3.12` below).

### Install

```bash
git clone https://github.com/KnigguKniggu-droid/vexgraph
cd vexgraph
python3 -m venv .venv && source .venv/bin/activate   # Windows: py -m venv .venv; .venv\Scripts\activate
pip install -e ".[dev]"
```

### Run to a first result

```bash
vexgraph serve                     # web UI on http://127.0.0.1:8000, using the committed store
vexgraph funnel owasp-pygoat       # the triage funnel as JSON
vexgraph check owasp-nodegoat      # CI gate: exit 1 if anything is affected
vexgraph check owasp-nodegoat --fail-on open --write-baseline vex-baseline.json   # accept today's risk once
vexgraph check owasp-nodegoat --fail-on open --baseline vex-baseline.json         # then fail only on new advisories
# write the baseline with the same --fail-on you gate on: an affected-only baseline doesn't cover open advisories
vexgraph verify owasp-pygoat       # re-check every decision's file:line citation; exit 1 if one fails
vexgraph simulate owasp-pygoat pyyaml 6.0.1   # what-if, rolled back
vexgraph openvex owasp-juice-shop > juice-shop.openvex.json
vexgraph sarif owasp-nodegoat -o nodegoat.sarif   # GitHub Code Scanning alerts at the import line
pytest -q                           # tests run against the committed store
```

Scan your own project:

```bash
vexgraph scan https://github.com/owner/repo      # clones it, scans lockfile + source, runs tiers 1 and 2
vexgraph scan ./path/to/project
vexgraph scan ./package-lock.json --name my-app  # lockfile only: no code reachability
```

### The Claude agent (optional, needs your own key)

- **Where the key goes:** on the Pages demo, the key box at the top of the Agent tab (kept in that tab's memory only, sent only to api.anthropic.com, never stored); locally, the `ANTHROPIC_API_KEY` environment variable in the shell where you start `vexgraph serve` or run `vexgraph triage` (or sign in once with `ant auth login`). Never commit it.
- **Provider and model:** Anthropic, `claude-sonnet-5-5` by default (Opus 5.5 selectable on Pages), to keep a run on your key cheap. Set `VEXGRAPH_MODEL=claude-opus-5-5` for the model the committed benchmark run used. Each run prints its token count and estimated cost, and stores both on the run.
- **Reproduce the benchmark's agent column:** `VEXGRAPH_MODEL=claude-opus-5-5 python bench/agent_run.py` decides the 22 labelled advisories the rules left open (the agent sees advisory ids, never the labels), runs the skeptic on every not_affected call, then `python bench/run.py` scores it. `--dry-run` lists the advisories without calling the API.
- **Without a key:** everything except live agent runs works. The **Run the triage agent** button replays the recorded run stored in the graph and labels it as recorded.

```bash
export ANTHROPIC_API_KEY=...        # Windows PowerShell: $env:ANTHROPIC_API_KEY="..."
vexgraph triage owasp-pygoat -n 8  # tier 3 on the open advisories, then the skeptic on each not_affected call
vexgraph triage owasp-pygoat -n 8 --no-skeptic   # cheaper: one agent only
vexgraph ask owasp-juice-shop "Which critical advisory does our code actually call, and where?"
```

### Use it from a coding agent (MCP)

```json
{ "mcpServers": { "vexgraph": { "command": "vexgraph", "args": ["mcp"] } } }
```

Then ask your agent, for example, "Can I ignore GHSA-8q59-q68h-6hv4 in owasp-pygoat?" It calls `get_vex_evidence` and `explain_path`, and gets the decision, the chain and the line of code.

The server opens the store **read-only** by default, so an agent can't change the graph by accident (the what-if `simulate_upgrade` still works: it rolls back). To let the agent record proposals with `record_vex_decision`, start it with `--write`: `"args": ["mcp", "--write"]` (or set `VEXGRAPH_MCP_WRITE=1`). Proposals still need a person to approve them with `vexgraph review`. If the web app is running, it holds the store and the MCP server stays read-only.

The repo ships a project [`.mcp.json`](.mcp.json) with two servers: Vexgraph's typed tools, and Relate's own read-only MCP server on the same store. It also ships a Claude Code skill, [`.claude/skills/vexgraph/SKILL.md`](.claude/skills/vexgraph/SKILL.md), with the graph model, a tested query catalog and the rules an agent should follow (undecided means open, never approve its own calls).

### Open the store with Relate's own tools

The committed store is a plain Relate directory store, so the stock `relate` CLI opens it directly ([install](https://relatedb.ai/docs/get-started/agent-quickstart.md)). Its schema is mirrored, git-diffable, in [`data/graph/.relate/schema/schema.cypher`](data/graph/.relate/schema/schema.cypher).

```bash
relate --database data/graph --read-only --mode envelope "MATCH (v:Vuln)-[:AFFECTS]->(r:Release) RETURN r.name AS package, count(v) AS advisories ORDER BY advisories DESC LIMIT 5"
relate serve --mcp stdio --database data/graph --read-only   # Relate's read_cypher (argument: statement) / get_schema tools
relate skill install --agent claude-code                     # teaches your agent Relate's Cypher dialect
```

Checked with relate 1.6.0 in Windows PowerShell against the committed store (6,255 nodes): the query runs, the MCP server starts and the skill installs. Our CI runs everything through the Python package, not the CLI.

### Guard a coding agent's installs (Claude Code hook)

Coding agents sometimes install packages that don't exist: the model invents a plausible name, and attackers register those names to catch it (slopsquatting). `vexgraph guard` checks every package an install or run command names, before it runs: npm, pnpm, yarn and bun installs, `npx` / `bunx` / `pnpm dlx` / `yarn dlx` (running a package nobody checked is the sharpest version of the risk), and pip, `python -m pip`, uv (`uv add`, `uv pip install`, `uvx`, `uv tool`), poetry, pdm and pipx. It finds them inside chained, backgrounded and multi-line commands, `bash -c "..."`, `$(...)`, behind `sudo`/`env`/`time`/`nohup` and `VAR=1` prefixes, under versioned or full paths (`/usr/bin/python3.12 -m pip`) and after options such as `npm --prefix web install`; `tests/test_guard.py` pins 20 of these wrappings. As a Claude Code `PreToolUse` hook it:

- **blocks** a package the registry has never heard of (exit code 2; the agent is told to check the real name);
- **asks you** when the install points at an extra or alternative index (`--extra-index-url`, `--registry`), since a same-named package on the other index can win ([dependency confusion](https://owasp.github.io/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse));
- **asks you** when a name is one edit away from a package already in the graph and isn't one itself (`lodahs` next to `lodash`: npm now holds that name as a "security holding package" to keep it from malicious use);
- **blocks** versions with known high or critical advisories, from the same sources the scanner uses, so the agent can pick a fixed version. Copy [`examples/claude-code-settings.json`](examples/claude-code-settings.json) into your project's `.claude/settings.json`.

```bash
vexgraph guard 'npm install lodash@4.17.11'   # prints the advisories for that version
echo '{"tool_input":{"command":"npm install express-jwt-validator-pro"}}' | vexgraph guard --hook   # exit 2: no such package
```

`pip install -r requirements.txt` (and `-c`) reads the file, nested `-r` files and hash-pinned lines included, and checks every requirement in it. Installs that no registry lookup can vouch for (`-e`, git or VCS URLs, tarballs, wheels, local paths, `github:user/repo`) ask you first instead of passing silently.

If the lookup itself fails (offline, registry down), the guard lets the command through and says so, so it never wedges the agent.

### Alerts in GitHub Code Scanning (SARIF)

```bash
vexgraph sarif <project> -o vexgraph.sarif   # add --fail-on affected|open to exit 1 like `vexgraph check`
```

Every advisory becomes one Code Scanning alert, placed where the graph says your code reaches it: the line that imports the vulnerable package, or, when it arrives deeper in the tree, the line that imports the package on its chain that pulls it in. NodeGoat's qs prototype-pollution advisory lands on `server.js:3`, `const express = require("express");`, with the message naming the chain `owasp-nodegoat → express@4.16.4 → qs@6.5.2`, the VEX status and tier, and the decision's evidence line. Advisories no source file reaches sit on the lockfile, line 1, so nothing silently disappears. `affected` is an error, open and `under_investigation` a warning (an agent's unreviewed `not_affected` included, as in `vexgraph check`), and a settled `not_affected` is a note with a SARIF suppression holding its VEX justification and impact statement. Rules carry the advisory summary, link, CWE tags and CVSS as `security-severity`, so GitHub ranks them like any other security alert. Fingerprints hash project, advisory and release, so an alert keeps its identity across runs and line moves.

The `code-scanning` job in [examples/vexgraph-gate.yml](examples/vexgraph-gate.yml) does it in CI; it alone gets `security-events: write`:

```yaml
- run: vexgraph sarif app -o vexgraph.sarif
- id: upload
  uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3  # v4.39.6
  with:
    sarif_file: vexgraph.sarif
```

GitHub's upload keeps a suppression but doesn't dismiss the alert by itself; the example's last step, `advanced-security/dismiss-alerts`, dismisses the suppressed ones and reopens any whose decision was later rejected.

## Where the data lives

- **Relate store:** `data/graph/` (directory mode), committed, including its two `.relate.lock` files (Relate needs them to open the directory). It holds 3 projects, 2,131 releases, 497 advisories, 842 source files and all 270 decisions. Advisory data is a snapshot taken on 9 December 2026; rescan to refresh it. Open it read-only from Python with `relate.connect("data/graph", read_only=True)`.
- Rebuilt on demand and not committed: `data/repos/` (shallow clones) and `data/cache/` (registry responses).
- Demo projects: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat), [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) and [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat). These are deliberately vulnerable training apps, which makes them good ground truth.

## Found in Relate

One Relate behaviour we hit that others committing a store to git will hit too, with a repro, for the Relate team:

- **A committed directory store can't be opened without its `.relate.lock` files.** They look like disposable lock files, so a typical `.gitignore` drops them, and then a fresh clone can't open the store. Relate 1.6.0, Python:

  ```python
  import relate, os
  db = relate.connect("/tmp/g"); db.execute("CREATE (:T {x: 1})"); db.close()
  os.remove("/tmp/g/.relate.lock"); os.remove("/tmp/g/wal/.relate.lock")
  relate.connect("/tmp/g")                  # OperationalError: ambiguous legacy storage role at /tmp/g/wal; explicit offline migration required
  relate.connect("/tmp/g", read_only=True)  # OperationalError: read-only open requires an existing database at /tmp/g
  ```

  Both messages point away from the cause. We commit the two lock files (see [Where the data lives](#where-the-data-lives)). A clearer error, or role markers under a name that doesn't read as a lock, would save the next person the hunt.

## Limits

- Reachability is static: regex import scanning plus member access on the imported name. Dynamic `require`, re-exports and framework magic can hide a use. String references are matched only for direct dependencies, so a package a framework loads from a different name (Sequelize's `dialect: 'sqlite'` loads `sqlite3`) can still look unreferenced. A package can also be reached through a package that is not in the lockfile. That's why tier 1 and 2 decisions are marked `medium` confidence and keep their reasoning in `impact_statement`.
- Tier 2 only fires when the vulnerable package is imported directly and no other imported package depends on it, and it never clears anything: a library can call the vulnerable function internally (a Django request parser, a Pillow decoder).
- Python dependency trees come from PyPI metadata, read from the wheel or sdist when PyPI's JSON has none, with extras followed (`pyjwt[crypto]` brings in cryptography). Dependencies that `requirements.txt` does not pin are resolved to the newest matching release and marked `inferred`.
- Only application source is in the graph: Dockerfiles, templates and CI config are not, so an advisory that depends on them stays under investigation.
- Text embeddings are an offline hashing model (no download, no key). They are lexical, not deeply semantic, and the CWE edges carry the semantic grouping.
- npm advisories give a vulnerable range, not a fixed version. The upgrade plan reads the fix from the range's upper bound when there is one.

## Built with

[Relate](https://relatedb.ai) (Apache-2.0; the WASM build `@relate/relate-wasm` 1.6.0 is vendored in `web/vendor/relate/`), FastAPI, Uvicorn, httpx, packaging, node-semver, the MCP Python SDK, the Anthropic Python SDK, the Anthropic TypeScript SDK (1.19.0, MIT, bundled for the browser in `web/vendor/anthropic-sdk.mjs`), Cytoscape.js (MIT, vendored in `web/vendor/`), and 3d-force-graph 1.80.3 (MIT, by Vasco Asturiano, vendored as `web/vendor/3d-force-graph.min.js` with its licence; the bundle includes three.js, MIT) for the 3D view, and Lenis 1.3.30 (MIT, by darkroom.engineering, vendored as `web/vendor/lenis.min.js` with its licence) for smooth scrolling on the story page and panels. Data comes from the npm registry and advisory database, PyPI's JSON API and the OSV export. Fonts are Archivo and JetBrains Mono, from Google Fonts.

**AI disclosure:** this project was built with substantial help from Claude (Anthropic): Claude Code wrote most of the code, tests and this README under the author's direction and review, and helped research the hackathon rules and competing entries. At runtime, the optional triage agent calls Claude (`claude-sonnet-5-5` by default; the committed benchmark run used `claude-opus-5-5`) through the Anthropic API; every decision it records stores the model and a hash of the prompt. The benchmark labels were written by reading the demo apps' source, and the reasoning for each is in `bench/labels.json`.

## License

MIT, see [LICENSE](LICENSE).
