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

/* ---- what-if upgrade, live: same steps as vex.simulate_upgrade on the server ---- */
function vkey(v) {
  return String(v).replace(/^[v=]/, "").split(/[-+]/)[0].split(".").map((x) => parseInt(x, 10) || 0);
}
function cmp(a, b) {
  const x = vkey(a), y = vkey(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
function satisfies(version, range) {
  // npm advisory ranges: "<1.2.3", ">=1.0.0 <1.2.3", joined by "||". Unparseable means affected.
  return range.split("||").some((clause) => {
    const parts = clause.trim().match(/(>=|<=|>|<|=)?\s*[v\d][\w.\-+]*/g);
    if (!parts) return true;
    return parts.every((p) => {
      const [, op = "=", ver] = p.match(/^(>=|<=|>|<|=)?\s*(.+)$/);
      const c = cmp(version, ver);
      return { ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c === 0 }[op];
    });
  });
}
export function stillAffected(eco, version, affectedRange, fixedIn) {
  if (eco === "npm") {
    const rng = affectedRange.includes(" ") ? affectedRange.slice(affectedRange.indexOf(" ") + 1) : affectedRange;
    return satisfies(version, rng);
  }
  if (fixedIn && fixedIn.length) return fixedIn.every((f) => cmp(version, f) < 0);
  return true;
}

export function simulateUpgrade(db, pid, pkg, version) {
  const q = (query, params) => exec(db, query, params).rows;
  const cur = q(`MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release) WHERE toLower(r.name) = toLower($name)
                 RETURN r.key AS key, r.ecosystem AS eco, r.name AS name, r.version AS version ORDER BY r.key`, { pid, name: pkg });
  if (!cur.length) throw new Error(`${pkg} is not installed in ${pid}`);
  const old = cur[0];
  const newKey = `${old.eco}:${old.name}@${version}`;
  const advisories = q(`MATCH (v:Vuln)-[:AFFECTS]->(:Release {key: $k})
                        RETURN v.id AS id, v.affected_range AS rng, v.fixed_in AS fixed`, { k: old.key });
  const still = advisories.filter((a) => stillAffected(old.eco, version, a.rng || "", a.fixed || [])).map((a) => a.id);
  const cleared = [...new Set(advisories.map((a) => a.id))].filter((id) => !still.includes(id)).sort();
  const count = `MATCH (:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln) RETURN count(DISTINCT v) AS n`;
  const before = q(count, { pid })[0].n;
  const t0 = performance.now();
  db.begin();
  let stale, after;
  try {
    q(`MATCH (p:Project {id: $pid})-[i:INCLUDES]->(r:Release {key: $old})
       MERGE (n:Release {key: $new}) SET n.name = r.name, n.version = $ver, n.ecosystem = r.ecosystem
       CREATE (p)-[:INCLUDES {dev: i.dev, inferred: false}]->(n)
       DELETE i`, { pid, old: old.key, new: newKey, ver: version });
    q(`UNWIND $ids AS vid MATCH (v:Vuln {id: vid}), (n:Release {key: $new}) MERGE (v)-[:AFFECTS]->(n)`, { ids: still, new: newKey });
    stale = q(`MATCH (x:VexDecision)-[:FOR]->(p:Project {id: $pid}), (x)-[:FOR_VERSION]->(r:Release {key: $old}), (x)-[:ASSESSES]->(v:Vuln)
               WHERE NOT (p)-[:INCLUDES]->(r)
               RETURN v.id AS vuln, x.status AS status, x.author AS author`, { pid, old: old.key });
    after = q(count, { pid })[0].n;
  } finally {
    db.rollback();
  }
  const check = q(count, { pid })[0].n;
  return { package: old.name, from: old.version, to: version, cleared, still_affecting: still,
           vulns_before: before, vulns_after: after, decisions_that_go_stale: stale,
           rolled_back: check === before, ms: Math.round(performance.now() - t0), live: true };
}

export function queryPlan(db, query, params) {
  const env = JSON.parse(db.classify(query, params ? JSON.stringify(params) : null));
  if (env.error) throw new Error(env.error);
  return { queryType: env.queryType, plan: env.plan };
}
