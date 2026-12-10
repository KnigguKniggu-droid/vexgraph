// node bench/latency.mjs: p50/p95 for every UI Cypher preset in Relate WASM on the Pages snapshot.
import fs from "fs";
import init, { RelateDb } from "../web/vendor/relate/relate.js";
import { buildGraph, readQuery, simulateUpgrade } from "../web/relate-live.js";

await init({ module_or_path: fs.readFileSync("web/vendor/relate/relate_bg.wasm") });
const db = buildGraph(RelateDb, JSON.parse(fs.readFileSync("docs/data/graph.json", "utf8")));
const src = fs.readFileSync("web/app.js", "utf8");
const block = src.slice(src.indexOf("const EXAMPLES = ["), src.indexOf("function renderExamples"));
const presets = [...block.matchAll(/\["([^"]+)", `([^`]+)`\]/g)].map((m) => m[2]);
const RUNS = 20, times = [];
for (const pid of ["owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"])
  for (const q of presets) {
    readQuery(db, q, { pid });
    for (let i = 0; i < RUNS; i++) { const t = performance.now(); readQuery(db, q, { pid }); times.push(performance.now() - t); }
  }
times.sort((a, b) => a - b);
const pct = (p) => times[Math.min(times.length - 1, Math.round((p / 100) * (times.length - 1)))];
console.log(`wasm presets: ${presets.length} queries x 3 projects x ${RUNS} runs, p50 ${pct(50).toFixed(1)} ms, p95 ${pct(95).toFixed(1)} ms, max ${times.at(-1).toFixed(1)} ms`);
const sim = [];
for (let i = 0; i < 10; i++) { const t = performance.now(); simulateUpgrade(db, "owasp-nodegoat", "express", "4.21.2"); sim.push(performance.now() - t); }
sim.sort((a, b) => a - b);
console.log(`wasm what-if upgrade (express 4.21.2, rolled back): p50 ${sim[5].toFixed(0)} ms`);
