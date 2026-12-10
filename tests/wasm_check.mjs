// node tests/wasm_check.mjs docs: rebuilds the exported graph in Relate WASM and runs
// every example query from the UI, comparing row counts with the pre-computed answers.
import fs from "fs";
import path from "path";
import init, { RelateDb } from "../web/vendor/relate/relate.js";
import { buildGraph, readQuery, simulateUpgrade } from "../web/relate-live.js";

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
try { readQuery(db, "CREATE (:X)"); bad++; console.log("FAIL write was not refused"); }
catch (e) { console.log("ok   write refused:", e.message.slice(0, 80)); }
process.exit(bad ? 1 : 0);
