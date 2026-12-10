/* Relate WASM in a Web Worker, so loading the graph never blocks the page. */
import init, { RelateDb } from "./vendor/relate/relate.js";
import { buildGraph, readQuery } from "./relate-live.js";

let db = null;
const ready = (async () => {
  const t0 = performance.now();
  await init({ module_or_path: new URL("./vendor/relate/relate_bg.wasm", import.meta.url) });
  const dump = await (await fetch(new URL("./data/graph.json", import.meta.url))).json();
  db = buildGraph(RelateDb, dump);
  const counts = readQuery(db, "MATCH (n) RETURN count(n) AS nodes").rows[0];
  const rels = readQuery(db, "MATCH ()-[r]->() RETURN count(r) AS rels").rows[0];
  postMessage({ type: "ready", nodes: counts.nodes, rels: rels.rels, ms: Math.round(performance.now() - t0) });
})().catch((e) => postMessage({ type: "failed", error: String(e && e.message || e) }));

onmessage = async ({ data }) => {
  try {
    await ready;
    if (!db) throw new Error("Relate WASM did not load");
    postMessage({ type: "result", id: data.id, result: readQuery(db, data.query, data.params) });
  } catch (e) {
    postMessage({ type: "result", id: data.id, error: String(e && e.message || e) });
  }
};
