# Security

Vexgraph is a security tool, so it holds itself to the same bar. This is what protects you when you use it.

## Your Anthropic key on the GitHub Pages demo

- The key stays in the tab's memory. It is never written to storage, a cookie or the URL, and the input is cleared once you press "Use key".
- The page's Content-Security-Policy allows scripts only from the site itself, and network calls only to the site and `https://api.anthropic.com`. Even if advisory text or an agent answer smuggled markup into the page, it could not load a script or send the key anywhere else.
- Every third-party script is vendored and checked: `docs/vendor/relate/` is byte-identical to npm `@relate/relate-wasm@1.6.0`, `cytoscape.min.js` to npm `cytoscape@3.35.0`. Google Fonts CSS is the only other thing the page loads.

## Untrusted text in the page

Advisory summaries, file paths, agent answers and decisions recorded by the agent are all escaped before they reach the page. Advisory links become links only when they are `http(s)`. The agent's markdown renderer escapes first and adds bold, code and tables after.

## Cypher

- Ad hoc Cypher (the Cypher tab, the agent's `read_cypher` tool, the MCP server) runs only when Relate classifies it as read-only, and in Relate's read-only access mode in the browser. Writes, `LOAD CSV` and schema changes are refused.
- On the local server those queries also get a 15-second budget, so one runaway query (a cartesian product, say) cannot hold the single Relate connection.
- Every query the app builds binds values as `$params`; no user or advisory text is spliced into Cypher.

## The local server (`vexgraph serve`)

- Binds to `127.0.0.1` by default.
- Refuses requests whose `Host` is not localhost (DNS rebinding) and writes whose `Origin` is another site (CSRF), so a web page you visit cannot scan, record decisions or spend your `ANTHROPIC_API_KEY` through it. To serve on another hostname, set `VEXGRAPH_ALLOWED_HOSTS`.
- Sends CSP, `X-Frame-Options: DENY`, `nosniff` and `no-referrer` headers.
- "Scan a project" clones only `https://github.com|gitlab.com|bitbucket.org/owner/repo`, rebuilt from the parts it checked, with symlinks checked out as plain files, no submodules and no credential prompts.

`tests/test_security.py` checks the server and Cypher guards on every CI run.

## Reporting

Open an issue, or for anything sensitive, a private security advisory on this repository.
