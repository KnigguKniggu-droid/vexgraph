// node tests/parity_dump.mjs: run every UI Cypher preset in Relate WASM on the Pages snapshot and print
// the full results as JSON, so tests/test_parity.py can compare them with native relate-db on data/graph.
import fs from "fs";
import init, { RelateDb } from "../web/vendor/relate/relate.js";
import { buildGraph, readQuery } from "../web/relate-live.js";

await init({ module_or_path: fs.readFileSync("web/vendor/relate/relate_bg.wasm") });
const db = buildGraph(RelateDb, JSON.parse(fs.readFileSync("docs/data/graph.json", "utf8")));
const src = fs.readFileSync("web/app.js", "utf8");
const block = src.slice(src.indexOf("const EXAMPLES = ["), src.indexOf("function renderExamples"));
const presets = [...block.matchAll(/\["([^"]+)", `([^`]+)`\]/g)].map((m) => [m[1], m[2]]);
const out = [];
for (const pid of ["owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"])
  for (const [name, q] of presets) out.push({ pid, name, rows: readQuery(db, q, { pid }, 1e9).rows });
process.stdout.write(JSON.stringify(out));
