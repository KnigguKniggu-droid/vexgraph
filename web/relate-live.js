/* Rebuild the committed Vexgraph store inside Relate WASM, then run read-only Cypher on it.
   Shared by the browser worker (relate-worker.js) and the Node test (tests/wasm_check.mjs). */

function exec(db, query, params, options) {
  const env = JSON.parse(db.execute(query, params ? JSON.stringify(params) : null, options ?? null));
  if (env.error) throw new Error(env.error);
  return env;
}

export function buildGraph(RelateDb, dump, chunk = 2000) {
  const db = new RelateDb();
  const byLabel = {};
  for (const n of dump.nodes) (byLabel[n.l] ??= []).push(n);
  for (const [label, nodes] of Object.entries(byLabel)) {
    const rows = nodes.map((n) => {
      const p = { ...n.p };
      const emb = p.embedding ?? null;
      delete p.embedding;
      return { id: n.id, p, emb };
    });
    const vec = label === "Vuln" ? " WITH n, row WHERE row.emb IS NOT NULL SET n.embedding = vector(row.emb, 256, FLOAT32)" : "";
    for (let i = 0; i < rows.length; i += chunk)
      exec(db, `UNWIND $rows AS row CREATE (n:\`${label}\`) SET n = row.p, n._eid = row.id${vec}`, { rows: rows.slice(i, i + chunk) });
    // Endpoint lookups must be labelled and indexed, or the relationship load crawls.
    exec(db, `CREATE INDEX eid_${label} IF NOT EXISTS FOR (n:\`${label}\`) ON (n._eid)`);
  }
  const byType = {};
  for (const r of dump.rels) (byType[`${r.t}|${r.la}|${r.lb}`] ??= []).push(r);
  for (const [key, rels] of Object.entries(byType)) {
    const [t, la, lb] = key.split("|");
    for (let i = 0; i < rels.length; i += chunk)
      exec(db, `UNWIND $rows AS row MATCH (a:\`${la}\` {_eid: row.a}) MATCH (b:\`${lb}\` {_eid: row.b})
                CREATE (a)-[r:\`${t}\`]->(b) SET r = row.p`, { rows: rels.slice(i, i + chunk) });
  }
  for (const stmt of dump.schema) exec(db, stmt);
  return db;
}

export function readQuery(db, query, params, limit = 200) {
  // Same guard as the server: Relate's own read access mode refuses any write.
  const env = exec(db, query, params, { readOnly: true });
  return { rows: env.rows.slice(0, limit), count: env.rows.length, truncated: env.rows.length > limit, ms: env.elapsed_ms };
}
