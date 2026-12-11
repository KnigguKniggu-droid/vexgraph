// node tests/wasm_check.mjs docs: rebuilds the exported graph in Relate WASM and runs
// every example query from the UI, comparing row counts with the pre-computed answers.
import fs from "fs";
import path from "path";
import init, { RelateDb } from "../web/vendor/relate/relate.js";
import { buildGraph, readQuery, simulateUpgrade, stillAffected } from "../web/relate-live.js";

const out = process.argv[2] || "docs";
await init({ module_or_path: fs.readFileSync("web/vendor/relate/relate_bg.wasm") });
const dump = JSON.parse(fs.readFileSync(path.join(out, "data/graph.json"), "utf8"));
let t = Date.now();
const db = buildGraph(RelateDb, dump);
console.log(`loaded ${dump.nodes.length} nodes, ${dump.rels.length} rels in ${Date.now() - t} ms`);
const src = fs.readFileSync("web/app.js", "utf8");
const block = src.slice(src.indexOf("const EXAMPLES = ["), src.indexOf("function renderExamples"));
const examples = [...block.matchAll(/\["([^"]+)", `([^`]+)`\]/g)].map((m) => [m[1], m[2]]);
let bad = 0;
for (const pid of ["owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"]) {
  examples.forEach(([name, q], i) => {
    const f = path.join(out, `data/cypher/${pid}/${i}.json`);
    const want = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")).count : null;
    try {
      t = Date.now();
      const got = readQuery(db, q, { pid });
      const ok = want === null || got.count === want;
      if (!ok) bad++;
      console.log(`${ok ? "ok  " : "DIFF"} ${pid} ${name}: ${got.count} rows (python ${want}) ${Date.now() - t} ms`);
    } catch (e) { bad++; console.log(`FAIL ${pid} ${name}: ${e.message}`); }
  });
}
// Live what-if upgrade: expected numbers match vex.simulate_upgrade on the server for these cases.
for (const [pid, pkg, ver, cleared, after] of [["owasp-nodegoat", "express", "4.21.2", 2, 219], ["owasp-pygoat", "django-allauth", "65.14.1", 3, 184]]) {
  const before = readQuery(db, "MATCH (n) RETURN count(n) AS n").rows[0].n;
  const r = simulateUpgrade(db, pid, pkg, ver);
  const ok = r.cleared.length === cleared && r.vulns_after === after && r.rolled_back
    && readQuery(db, "MATCH (n) RETURN count(n) AS n").rows[0].n === before;
  if (!ok) bad++;
  console.log(`${ok ? "ok  " : "FAIL"} simulate ${pkg}@${ver}: clears ${r.cleared.length}, ${r.vulns_before} -> ${r.vulns_after}, rolled back ${r.rolled_back}`);
}
// Same version logic as vex._still_affected: every AFFECTS edge must agree with its range,
// or the live what-if answers would differ from the server's.
const edges = readQuery(db, `MATCH (v:Vuln)-[:AFFECTS]->(r:Release) RETURN r.ecosystem AS eco, r.key AS k, r.version AS ver,
  v.id AS id, v.affected_range AS rng, v.fixed_in AS fx`, {}, 1e6).rows;
const disagree = edges.filter((e) => !stillAffected(e.eco, e.ver, e.rng || "", e.fx || []));
if (disagree.length) bad++;
console.log(`${disagree.length ? "FAIL" : "ok  "} ${edges.length} AFFECTS edges agree with their ranges${disagree.length ? ": " + disagree.slice(0, 3).map((e) => e.k + " " + e.id).join(", ") : ""}`);
for (const [pid, pkg, ver, check] of [
  ["owasp-pygoat", "pyyaml", "5.1", (r) => r.cleared.length === 0],
  ["owasp-pygoat", "django", "4.2", (r) => r.cleared.length === 0],
  ["owasp-nodegoat", "cross-spawn", "6.0.5", (r) => r.cleared.length === 0],
  ["owasp-pygoat", "django", "5.0.0", (r) => r.still_affecting.includes("GHSA-vm8q-m57g-pff3") && r.vulns_before - r.vulns_after === r.cleared.length],
  // NodeGoat installs qs 0.6.6, 5.2.1 and 6.5.2: a bump to 6.5.3 replaces 6.5.2, as on the server.
  ["owasp-nodegoat", "qs", "6.5.3", (r) => r.from === "6.5.2"],
]) {
  const r = simulateUpgrade(db, pid, pkg, ver);
  if (!check(r)) bad++;
  console.log(`${check(r) ? "ok  " : "FAIL"} simulate ${pkg}@${ver}: clears ${r.cleared.length}, ${r.vulns_before} -> ${r.vulns_after}`);
}
for (const ver of ["", "banana"]) {
  try { simulateUpgrade(db, "owasp-nodegoat", "express", ver); bad++; console.log(`FAIL simulate accepted version '${ver}'`); }
  catch (e) { console.log(`ok   simulate refused '${ver}': ${e.message}`); }
}
const loops = readQuery(db, `MATCH (proj:Project {id: 'owasp-nodegoat'})-[:INCLUDES]->(r:Release {name: 'babel-types'})
  MATCH path = (r)<-[:DEPENDS_ON*0..12 {project: 'owasp-nodegoat'}]-(root:Release)<-[:DEPENDS_ON {project: 'owasp-nodegoat'}]-(proj)
  WHERE all(n IN nodes(path) WHERE single(m IN nodes(path) WHERE m = n))
  RETURN [n IN nodes(path) | elementId(n)] AS ids`, {}, 1e6).rows.filter((r) => new Set(r.ids).size !== r.ids.length);
if (loops.length) bad++;
console.log(`${loops.length ? "FAIL" : "ok  "} chains through a dependency cycle stay simple`);
try { readQuery(db, "CREATE (:X)"); bad++; console.log("FAIL write was not refused"); }
catch (e) { console.log("ok   write refused:", e.message.slice(0, 80)); }
process.exit(bad ? 1 : 0);
