/* The triage agent, running in the judge's browser on the GitHub Pages demo.
   Claude (via the Anthropic SDK, with the judge's own key) calls tools; every tool is
   Cypher against the Relate WASM graph in this tab. Decisions are written to that
   in-browser graph only: nothing is saved, and the key never leaves this tab except
   to api.anthropic.com. */
import { Anthropic, betaTool } from "./vendor/anthropic-sdk.mjs";

const PRICES = { "claude-opus-5-5": [4, 20, 0.2, 5], "claude-sonnet-5-5": [2, 10, 0.1, 2.5] };
const USAGE_KEYS = ["input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"];
export function costUsd(usage, model) {
  const p = PRICES[model];
  return p ? USAGE_KEYS.reduce((s, k, i) => s + (usage[k] || 0) * p[i], 0) / 1e6 : null;
}

const sourceCache = {};
async function sources(project) {
  sourceCache[project] ??= fetch(`./data/source/${encodeURIComponent(project)}.json`).then((r) => r.json());
  return sourceCache[project];
}
const dump = (x) => JSON.stringify(x, null, 1).slice(0, 12000);
const str = (description) => ({ type: "string", description });
const int = (description) => ({ type: "integer", description });

function tools({ cypher, write, model }) {
  const shown = {};
  // A typo'd project id must be an error the model sees, not an empty answer it reads as "nothing found".
  let known = null;
  const guard = (t) => {
    if (!t.input_schema?.properties?.project) return t;
    const run = t.run;
    t.run = async (a) => {
      known ??= cypher("MATCH (p:Project) RETURN p.id AS id", {}).then((r) => r.rows.map((x) => x.id));
      const ids = await known;
      if (!ids.includes(a.project)) return `error: no project '${a.project}'. Known projects: ${ids.join(", ")}`;
      return run(a);
    };
    return t;
  };
  return [
    betaTool({
      name: "open_vulns",
      description: "Advisories in a project that no current decision has settled, most severe first.",
      inputSchema: { type: "object", properties: { project: str("Project id."), limit: int("Max rows (default 15).") }, required: ["project"] },
      run: async ({ project, limit = 15 }) => dump((await cypher(
        `MATCH (p:Project {id: $pid})-[i:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
         WHERE NOT EXISTS { MATCH (x:VexDecision)-[:ASSESSES]->(v), (x)-[:FOR]->(p)
                            WHERE x.status = 'not_affected' AND NOT coalesce(x.review, '') IN ['rejected', 'refuted'] }
         RETURN v.id AS id, v.severity AS severity, v.summary AS summary, r.key AS release, i.dev AS dev
         ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'moderate' THEN 2 ELSE 3 END LIMIT $limit`,
        { pid: project, limit })).rows),
    }),
    betaTool({
      name: "vuln_paths",
      description: "An advisory's details, the dependency chains that bring the vulnerable version into the project, and which of the project's files import a package on each chain.",
      inputSchema: { type: "object", properties: { project: str("Project id."), vuln_id: str("Advisory id.") }, required: ["project", "vuln_id"] },
      run: async ({ project, vuln_id }) => {
        const adv = (await cypher(`MATCH (v:Vuln {id: $vid}) OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w)
          RETURN v.id AS id, v.summary AS summary, v.details AS details, v.severity AS severity,
                 v.affected_range AS affected_range, v.fixed_in AS fixed_in, collect(w.id) AS cwes`, { vid: vuln_id })).rows;
        const chains = (await cypher(`MATCH (proj:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(:Vuln {id: $vid})
          MATCH path = SHORTEST 6 (proj)-[:DEPENDS_ON {project: $pid}]->{1,13}(r)
          WHERE all(n IN nodes(path) WHERE single(m IN nodes(path) WHERE m = n))
          WITH path ORDER BY length(path) LIMIT 6
          UNWIND nodes(path) AS hop
          OPTIONAL MATCH (hop)-[:VERSION_OF]->(:Package)<-[i:IMPORTS]-(f:SourceFile)<-[:HAS_FILE]-(:Project {id: $pid})
          RETURN [n IN nodes(path) | coalesce(n.name + '@' + n.version, n.id)] AS chain, hop.name AS package,
                 collect(DISTINCT f.path + ':' + toString(i.lines[0]))[0..4] AS imported_at`, { pid: project, vid: vuln_id })).rows;
        return dump({ advisory: adv[0] || null, chains });
      },
    }),
    betaTool({
      name: "code_usage",
      description: "The project's source files that import a package, with the members used and the import lines. '(string)' means loaded by name from config.",
      inputSchema: { type: "object", properties: { project: str("Project id."), package: str("Package name.") }, required: ["project", "package"] },
      run: async ({ project, package: pkg }) => dump((await cypher(
        `MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[i:IMPORTS]->(k:Package)
         WHERE toLower(k.key) ENDS WITH ':' + toLower($pkg)
         RETURN f.path AS path, f.test AS test, i.symbols AS symbols, i.lines AS lines LIMIT 40`, { pid: project, pkg })).rows),
    }),
    betaTool({
      name: "find_usages",
      description: "Search the project's source for an identifier (for example a vulnerable function name). Returns up to 5 hits per file.",
      inputSchema: { type: "object", properties: { project: str("Project id."), symbol: str("Text to find.") }, required: ["project", "symbol"] },
      run: async ({ project, symbol }) => {
        const src = await sources(project);
        const out = [];
        for (const [path, text] of Object.entries(src)) {
          if (!text || !text.includes(symbol)) continue;
          const hits = text.split("\n").map((l, i) => [i + 1, l.trim()]).filter(([, l]) => l.includes(symbol)).slice(0, 5);
          out.push({ path, hits: hits.map(([line, code]) => ({ line, code: code.slice(0, 200) })) });
          if (out.length >= 40) break;
        }
        return dump(out);
      },
    }),
    betaTool({
      name: "read_source",
      description: "Read lines of one of the project's source files.",
      inputSchema: { type: "object", properties: { project: str("Project id."), path: str("File path."), start: int("First line (default 1)."), end: int("Last line (default 120).") }, required: ["project", "path"] },
      run: async ({ project, path, start = 1, end = 120 }) => {
        const text = (await sources(project))[path];
        if (text == null) return `error: ${path} is not a source file of ${project}`;
        const lines = text.split("\n");
        return lines.slice(Math.max(1, start) - 1, end).map((l, i) => `${Math.max(1, start) + i}: ${l}`).join("\n") + `\n(total ${lines.length} lines)`;
      },
    }),
    betaTool({
      name: "prior_decisions",
      description: "Decisions already recorded on similar advisories (vector search over advisory embeddings). Re-verify them; never copy blindly.",
      inputSchema: { type: "object", properties: { vuln_id: str("Advisory id.") }, required: ["vuln_id"] },
      run: async ({ vuln_id }) => {
        const rows = (await cypher(`MATCH (seed:Vuln {id: $vid})
          MATCH (v:Vuln) SEARCH v IN (VECTOR INDEX vuln_embedding FOR seed.embedding LIMIT 40) SCORE AS score
          MATCH (x:VexDecision)-[:ASSESSES]->(v) WHERE x.tier IN ['3', 'human']
          MATCH (x)-[:FOR]->(p:Project)
          RETURN x.id AS decision, v.id AS vuln, v.summary AS summary, p.id AS project, x.status AS status,
                 x.justification AS justification, x.impact_statement AS reason, x.review AS review,
                 x.review_reason AS review_reason, v.id = $vid AS same_advisory, score
          ORDER BY same_advisory DESC, score DESC LIMIT 5`, { vid: vuln_id })).rows;
        shown[vuln_id] = Object.fromEntries(rows.map((r) => [r.decision, r.score]));
        return dump(rows);
      },
    }),
    betaTool({
      name: "read_cypher",
      description: "Run a read-only Cypher query on the Vexgraph Relate graph. Bind values as $params. Writes are refused.",
      inputSchema: { type: "object", properties: { query: str("Cypher."), params: { type: "object", description: "Parameters." } }, required: ["query"] },
      run: async ({ query, params }) => {
        try { const r = await cypher(query, params || {}); return dump({ rows: r.rows, count: r.count }); }
        catch (e) { return `error: ${e.message}`; }
      },
    }),
    betaTool({
      name: "record_vex_decision",
      description: "Record a VEX decision in the graph, linked to the advisory, the assessed version and the evidence file. Evidence that doesn't check out downgrades it to under_investigation.",
      inputSchema: { type: "object", properties: {
        project: str("Project id."), vuln_id: str("Advisory id."),
        status: { type: "string", enum: ["affected", "not_affected", "under_investigation"] },
        impact_statement: str("One or two sentences: why."),
        justification: str("Required for not_affected (OpenVEX justification)."),
        action_statement: str("Required for affected: what to do."),
        evidence_path: str("Source file the decision rests on, if any."), evidence_line: int("Line in that file."),
      }, required: ["project", "vuln_id", "status", "impact_statement"] },
      run: async (a) => {
        try {
          return dump(await write(a.project, a.vuln_id, {
            status: a.status, justification: a.justification, impact_statement: a.impact_statement,
            action_statement: a.action_statement || (a.status === "affected" ? "Upgrade to a fixed version." : ""),
            author: `agent:browser:${model}`, model,
            evidence: a.evidence_path ? [{ path: a.evidence_path, line: a.evidence_line || 0 }] : [],
            informed_by: Object.entries(shown[a.vuln_id] || {}).map(([decision, score]) => ({ decision, score })),
          }));
        } catch (e) { return `error: ${e.message}`; }
      },
    }),
  ].map(guard);
}

let promptCache = null;
export async function runBrowserAgent({ apiKey, model, project, vulns, question, cypher, write, onStep }) {
  promptCache ??= fetch("./data/agent/system.json").then((r) => r.json());
  const prompts = await promptCache;
  const client = new Anthropic({ apiKey, dangerouslyAllowBrowser: true });
  const content = question || prompts.triage.replace("{project}", project).replace("{ids}", vulns.map((v) => `- ${v}`).join("\n"));
  const runner = client.beta.messages.toolRunner({
    model, max_tokens: 16000, max_iterations: 8 * Math.max(1, (vulns || []).length) + 8,
    system: `${prompts.system}\n\nThe user is looking at project '${project}'. This run is in the user's browser: the graph is Relate WASM, and decisions you record live only in this tab.`,
    tools: tools({ cypher, write, model }),
    messages: [{ role: "user", content }],
    output_config: { effort: "medium" },
    cache_control: { type: "ephemeral" },
  });
  const usage = {};
  const trace = [];
  let final = null;
  for await (const message of runner) {
    final = message;
    for (const k of USAGE_KEYS) usage[k] = (usage[k] || 0) + (message.usage?.[k] || 0);
    for (const b of message.content) if (b.type === "tool_use") { trace.push({ tool: b.name, input: b.input }); onStep?.({ tool: b.name, input: b.input }); }
    onStep?.({ usage, cost: costUsd(usage, model) });
  }
  const answer = final?.stop_reason === "refusal" ? "The model declined this request."
    : (final?.content || []).filter((b) => b.type === "text").map((b) => b.text).join("");
  return { answer, trace, usage, cost_usd: costUsd(usage, model), model };
}
export { tools as buildTools };
