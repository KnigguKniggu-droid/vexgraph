# Vexgraph

Read HANDOFF.md first: architecture, rules, and the checks every change must pass.

# Commands
- Install: pip install -e ".[dev]"
- Run: vexgraph serve (http://127.0.0.1:8000)
- Rebuild Pages after any web/ change: vexgraph export-static
- Checks (all must pass): pytest -q; python bench/run.py; node tests/wasm_check.mjs docs; node tests/agent_tools_check.mjs; git status --porcelain data/graph prints nothing

# Gotchas
- Never write to data/graph (no seed, scan or triage): it holds a paid agent run that can't be redone.
- Edit web/, never docs/ (docs/ is generated). Bump the ?v= tags in web/index.html when CSS or JS changes.
- Pages CSP is generated in vexgraph/static_export.py pages_csp(). Self-host every asset; add a host there only if it can't be self-hosted.
- Never commit an API key. Work on a branch and open a PR; never push to main.
