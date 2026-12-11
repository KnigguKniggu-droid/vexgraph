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
// PEP 440 ordering, enough for advisories: 5.2b1 < 5.2rc1 < 5.2 < 5.2.post1.
function pep440(v) {
  const m = String(v).trim().toLowerCase().match(/^v?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?/);
  if (!m) return null;
  const rel = m[1].split(".").map(Number);
  while (rel.length > 1 && rel[rel.length - 1] === 0) rel.pop();
  const pre = m[2] ? { a: -3, alpha: -3, b: -2, beta: -2 }[m[2]] ?? -1 : 0;
  let phase = [pre, m[2] ? Number(m[3] || 0) : 0, m[4] ? 1 : 0, m[4] ? Number(m[5] || 0) : 0];
  if (m[6] && !m[2] && !m[4]) phase = [-4, Number(m[7] || 0), 0, 0];
  return { rel, phase };
}
function pepCmp(a, b) {
  const x = pep440(a) || pep440("0"), y = pep440(b) || pep440("0");
  for (let i = 0; i < Math.max(x.rel.length, y.rel.length); i++) {
    const d = (x.rel[i] || 0) - (y.rel[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  for (let i = 0; i < 4; i++) if (x.phase[i] !== y.phase[i]) return x.phase[i] < y.phase[i] ? -1 : 1;
  return 0;
}
export function validVersion(eco, version) {
  const v = String(version || "").trim();
  if (!v) return false;
  return eco === "npm" ? /^[v=]?\d+\.\d+\.\d+(-[\w.]+)?(\+[\w.]+)?$/.test(v) : pep440(v) !== null && /^v?\d/.test(v);
}
export function stillAffected(eco, version, affectedRange, fixedIn) {
  if (eco === "npm") {
    const rng = affectedRange.includes(" ") ? affectedRange.slice(affectedRange.indexOf(" ") + 1) : affectedRange;
    return satisfies(version, rng);
  }
  // Same rule as vex._pypi_affected: safe at or past the newest fix, or past a fix on
  // this version's own major.minor line. Unfixed lines stay affected.
  if (fixedIn && fixedIn.length) {
    const newest = fixedIn.reduce((a, b) => (pepCmp(a, b) >= 0 ? a : b));
    if (pepCmp(version, newest) >= 0) return false;
    const line = (x) => { const r = (pep440(x) || pep440("0")).rel; return `${r[0] || 0}.${r[1] || 0}`; };
    return !fixedIn.some((f) => pepCmp(f, version) <= 0 && line(f) === line(version));
  }
  return true;
}

export function simulateUpgrade(db, pid, pkg, version) {
  const q = (query, params) => exec(db, query, params).rows;
  const cur = q(`MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release) WHERE toLower(r.name) = toLower($name)
                 RETURN r.key AS key, r.ecosystem AS eco, r.name AS name, r.version AS version ORDER BY r.key`, { pid, name: pkg });
  if (!cur.length) throw new Error(`${pkg} is not installed in ${pid}`);
  version = String(version || "").trim();
  if (!validVersion(cur[0].eco, version)) throw new Error(`'${version}' is not a valid ${cur[0].eco} version`);
  // Same rule as the server: bump the newest installed version at or below the target, not the first by key.
  const vc = cur[0].eco === "pypi" ? pepCmp : cmp;
  const below = cur.filter((r) => vc(r.version, version) <= 0);
  const old = below.length ? below.reduce((a, b) => (vc(b.version, a.version) > 0 ? b : a)) : cur[0];
  const newKey = `${old.eco}:${old.name}@${version}`;
  const advisories = q(`MATCH (v:Vuln)-[:AFFECTS]->(:Release {key: $k})
                        RETURN v.id AS id, v.affected_range AS rng, v.fixed_in AS fixed`, { k: old.key });
  // Same as the server: a target release already in the graph keeps its own AFFECTS edges.
  const known = new Set(q(`MATCH (v:Vuln)-[:AFFECTS]->(:Release {key: $k}) RETURN v.id AS id`, { k: newKey }).map((r) => r.id));
  const still = [...new Set(advisories.filter((a) => newKey === old.key || known.has(a.id)
    || stillAffected(old.eco, version, a.rng || "", a.fixed || [])).map((a) => a.id))].sort();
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

/* ---- record a decision in the in-browser graph (this tab only; nothing is saved) ---- */
const STATUSES = ["affected", "not_affected", "under_investigation"];
const JUSTIFICATIONS = ["component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"];
export function recordDecision(db, pid, vid, d) {
  if (!STATUSES.includes(d.status)) throw new Error(`status must be one of ${STATUSES.join(", ")}`);
  if (d.status === "not_affected" && !JUSTIFICATIONS.includes(d.justification))
    throw new Error(`not_affected needs a justification: one of ${JUSTIFICATIONS.join(", ")}`);
  const q = (query, params) => exec(db, query, params).rows;
  const problems = [];
  for (const ev of d.evidence || []) {
    const f = q(`MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path}) RETURN f.loc AS loc`, { pid, path: ev.path });
    if (!f.length) problems.push(`${ev.path} is not a source file of ${pid}`);
    else if (ev.line && !(ev.line > 0 && ev.line <= f[0].loc)) problems.push(`${ev.path} has ${f[0].loc} lines, not ${ev.line}`);
  }
  // Fails closed, like the server: evidence that doesn't check out downgrades the call.
  if (problems.length) d = { ...d, status: "under_investigation", justification: null,
    impact_statement: `${d.impact_statement || ""} [Downgraded: evidence did not check out: ${problems.join("; ")}]`, evidence: [] };
  const rel = q(`MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(:Vuln {id: $vid}) RETURN r.key AS k ORDER BY k LIMIT 1`, { pid, vid });
  if (!rel.length) throw new Error(`${vid} does not affect any release installed in ${pid}`);
  const id = (crypto.randomUUID && crypto.randomUUID()) || String(Math.random()).slice(2);
  q(`MATCH (v:Vuln {id: $vid}), (p:Project {id: $pid}), (r:Release {key: $rel})
     CREATE (x:VexDecision {id: $id, status: $status, justification: $justification, impact_statement: $impact,
             action_statement: $action, tier: '3', confidence: 'medium', author: $author, model: $model,
             created_at: $at, review: 'proposed', session: 'browser'})
     CREATE (x)-[:ASSESSES]->(v), (x)-[:FOR]->(p), (x)-[:FOR_VERSION]->(r)`,
    { vid, pid, rel: rel[0].k, id, status: d.status, justification: d.justification || null, impact: d.impact_statement || "",
      action: d.action_statement || "", author: d.author, model: d.model, at: new Date().toISOString() });
  for (const ev of d.evidence || [])
    q(`MATCH (x:VexDecision {id: $id}), (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path}) CREATE (x)-[:EVIDENCE {line: $line}]->(f)`,
      { id, pid, path: ev.path, line: ev.line || 0 });
  for (const inf of d.informed_by || [])
    q(`MATCH (x:VexDecision {id: $id}), (y:VexDecision {id: $prior}) CREATE (x)-[:INFORMED_BY {score: $score}]->(y)`,
      { id, prior: inf.decision, score: inf.score || 0 });
  return { id, project: pid, vuln: vid, release: rel[0].k, status: d.status, justification: d.justification || null,
           impact_statement: d.impact_statement, evidence: d.evidence || [], evidence_problems: problems };
}
