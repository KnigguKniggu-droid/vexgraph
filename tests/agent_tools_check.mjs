// node tests/agent_tools_check.mjs: every tool of the in-browser agent, run against the Pages graph in Relate WASM (no API call).
import fs from "fs";
globalThis.fetch = async (u) => ({ json: async () => JSON.parse(fs.readFileSync("docs/" + String(u).replace("./", ""), "utf8")) });
const R = new URL("../web/", import.meta.url).href;
const { default: init, RelateDb } = await import(R + "vendor/relate/relate.js");
const { buildGraph, readQuery, recordDecision } = await import(R + "relate-live.js");
const { buildTools } = await import(R + "browser-agent.js");
await init({ module_or_path: fs.readFileSync(new URL("vendor/relate/relate_bg.wasm", R)) });
const db = buildGraph(RelateDb, JSON.parse(fs.readFileSync("docs/data/graph.json", "utf8")));
const tools = buildTools({ cypher: async (q, p) => readQuery(db, q, p), write: async (pid, v, d) => recordDecision(db, pid, v, d), model: "claude-sonnet-5-5" });
const by = Object.fromEntries(tools.map((t) => [t.name, t]));
const pid = "owasp-nodegoat", vid = "GHSA-hrpp-h998-j3pp";
for (const [n, a] of [["open_vulns", { project: pid, limit: 3 }], ["vuln_paths", { project: pid, vuln_id: vid }], ["code_usage", { project: pid, package: "express" }],
  ["find_usages", { project: pid, symbol: "extended" }], ["read_source", { project: pid, path: "app/routes/index.js", end: 5 }],
  ["prior_decisions", { vuln_id: vid }], ["read_cypher", { query: "MATCH (n) RETURN count(n) AS n" }], ["read_cypher", { query: "CREATE (:X)" }],
  ["record_vex_decision", { project: pid, vuln_id: vid, status: "affected", impact_statement: "test", evidence_path: "server.js", evidence_line: 3 }],
  ["record_vex_decision", { project: pid, vuln_id: vid, status: "not_affected", justification: "vulnerable_code_not_present", impact_statement: "t", evidence_path: "nope.js", evidence_line: 3 }]]) {
  const out = await by[n].run(a);
  console.log("==", n, String(out).slice(0, 260).replace(/\n/g, " "));
}
const vp = JSON.parse(await by.vuln_paths.run({ project: pid, vuln_id: vid }));
if (!vp.chains.length || vp.chains.some((c) => c.chain[0] !== pid || new Set(c.chain).size !== c.chain.length)) {
  console.log("FAIL vuln_paths chains", JSON.stringify(vp.chains[0])); process.exit(1);
}
const typo = await by.open_vulns.run({ project: "nodegoat", limit: 3 });
if (!String(typo).startsWith("error: no project")) { console.log("FAIL unknown project gave", String(typo).slice(0, 80)); process.exit(1); }
console.log(readQuery(db, "MATCH (x:VexDecision {session:'browser'})-[i:INFORMED_BY]->() RETURN count(i) AS n").rows);
const n = readQuery(db, "MATCH (x:VexDecision {session:'browser'}) RETURN x.status AS s ORDER BY s").rows.map((r) => r.s);
if (JSON.stringify(n) !== JSON.stringify(["affected", "under_investigation"])) { console.log("FAIL browser decisions", n); process.exit(1); }
console.log("ok   browser agent tools");
