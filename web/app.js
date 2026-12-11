/* Vexgraph UI: plain JS over the JSON API. */
const $ = (s) => document.querySelector(s);
const state = { project: null, vulns: [], cy: null, history: [], selected: null };
const REVIEW_LABEL = { proposed: "awaiting your review", approved: "approved", rejected: "rejected: back in the inbox", refuted: "refuted by the skeptic: back in the inbox", needs_rereview: "back for review: it leaned on a rejected decision" };
const REACH_LABEL = { used: "used by your code", reachable: "reachable", "test-only": "tests/tooling only", unreferenced: "not referenced" };
const SEV_RANK = { critical: 4, high: 3, moderate: 2, medium: 2, low: 1, unknown: 0 };

const STATIC = !!window.VEXGRAPH_STATIC;

/* On the static snapshot, real Relate (WASM) runs in a worker and answers Cypher in the tab. */
const live = { worker: null, state: "off", info: null, next: 0, waiting: new Map(), readyWaiters: [], key: null, model: "claude-sonnet-5-5" };
const QUERY_TIMEOUT_MS = 15000;
const VERSION_RE = /^v?\d+(\.\d+){0,3}([-+.][0-9A-Za-z.-]+)?$/;
function startLive() {
  const gen = (live.gen || 0) + 1;
  live.gen = gen;
  try {
    live.worker = new Worker("./relate-worker.js", { type: "module" });
  } catch (e) { live.state = "failed"; return; }
  live.state = "loading"; live.progress = null;
  setTimeout(() => {  // a worker that never reports back (old browser, blocked WASM) must not hang the page
    if (live.gen !== gen || live.state !== "loading") return;
    live.state = "failed"; live.info = { error: "timed out loading the graph" };
    live.readyWaiters.splice(0).forEach((f) => f()); showLiveBadge();
  }, 90000);
  live.worker.onmessage = ({ data }) => {
    if (live.gen !== gen) return;
    if (data.type === "ready" || data.type === "failed") {
      live.state = data.type; live.info = data;
      live.readyWaiters.splice(0).forEach((f) => f());
      showLiveBadge();
    } else if (data.type === "progress") {
      live.progress = data; showLiveBadge();
    } else if (data.type === "result") {
      const w = live.waiting.get(data.id); live.waiting.delete(data.id);
      if (w) { clearTimeout(w.timer); data.error ? w.reject(new Error(data.error)) : w.resolve(data.result); }
    }
  };
  live.worker.onerror = () => { if (live.gen !== gen) return; live.state = "failed"; live.readyWaiters.splice(0).forEach((f) => f()); showLiveBadge(); };
  showLiveBadge();
}
// Backstop: Relate's own statement timeout (10 s, set in the worker) normally ends a runaway query.
// If the worker still hasn't answered by 15 s, or the user presses Cancel, replace the worker.
function restartLive(reason) {
  if (!live.worker) return;
  live.worker.terminate();
  const pending = [...live.waiting.values()]; live.waiting.clear();
  pending.forEach((w) => { clearTimeout(w.timer); w.reject(new Error(reason)); });
  startLive();
}
function showLiveBadge() {
  const el = $("#live-badge");
  if (!el) return;
  const pr = live.progress;
  el.innerHTML = live.state === "ready"
    ? `Live Relate WASM 1.6.0 in your browser: ${live.info.nodes.toLocaleString()} nodes, ${live.info.rels.toLocaleString()} relationships, loaded in ${(live.info.ms / 1000).toFixed(1)} s. Any read-only Cypher works.`
    : live.state === "loading" ? `Loading Relate WASM 1.6.0 and the graph into your browser${pr ? `: ${esc(pr.stage)}${pr.mb != null ? ` (${pr.mb.toFixed(1)} MB)` : ""}` : ""}...`
    : `Relate WASM couldn't start in this browser${live.info?.error ? ` (${esc(live.info.error)})` : ""}. A current Chrome or Edge is recommended. Everything else still works: the example queries below show pre-computed results, and the Agent tab shows the recorded run.`;
  el.classList.toggle("failed", live.state === "failed");
}
async function liveCall(msg) {
  if (live.state === "loading") await new Promise((r) => live.readyWaiters.push(r));
  if (live.state !== "ready") return null;
  const id = ++live.next;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (live.waiting.has(id)) restartLive(`Stopped after ${QUERY_TIMEOUT_MS / 1000} s. Add a LIMIT or bound the path length (for example [*1..3]) and run it again.`);
    }, QUERY_TIMEOUT_MS);
    live.waiting.set(id, { resolve, reject, timer });
    live.worker.postMessage({ id, ...msg });
  });
}
const liveQuery = (query, params) => liveCall({ query, params });
function staticPath(path) {
  const [p, q] = path.split("?");
  const params = new URLSearchParams(q || "");
  let f = p.replace(/^\/api\//, "data/");
  for (const [k, v] of params) f += `/${k}-${encodeURIComponent(v).replace(/%/g, "_")}`;
  return f + ".json";
}
async function api(path, opts = {}) {
  if (STATIC) {
    const sim = path.match(/^\/api\/projects\/([^/]+)\/simulate\?(.*)$/);
    if (sim) {
      const q = new URLSearchParams(sim[2]);
      const r = await liveCall({ op: "simulate", pid: decodeURIComponent(sim[1]), package: q.get("package"), version: q.get("version") });
      if (r) return r;
      throw new Error("Relate WASM isn't running in this browser, so the upgrade can't be simulated here.");
    }
    if (opts.method && opts.method !== "GET") {
      if (path.startsWith("/api/agent/triage")) path = `/api/agent/replay/${opts.body.project}`;
      else if (path === "/api/cypher/plan") {
        const r = await liveCall({ op: "plan", query: opts.body.query, params: opts.body.params });
        if (r) return r;
        throw new Error("Relate WASM isn't running in this browser, so the plan isn't available here.");
      } else if (path === "/api/cypher") {
        const r = await liveQuery(opts.body.query, opts.body.params);
        if (r) return r;
        const hit = EXAMPLES.findIndex(([, q]) => q === opts.body.query);
        if (hit < 0) throw new Error("Relate WASM isn't running in this browser, so only the example queries are available here. Clone the repo and run it to query freely.");
        path = `/api/cypher/${state.project}/${hit}`;
      } else if (path === "/api/agent/ask") {
        throw new Error("To ask the agent a question here, paste your Anthropic key in the box above and it runs live in this tab. Without a key, press Run the triage agent to see the recorded run.");
      } else throw new Error("This page is the static demo, so it can't scan or save decisions. Clone the repo and run vexgraph serve for that; everything else here is live.");
    }
    const r = await fetch(staticPath(path));
    if (!r.ok) throw new Error("Not included in the static snapshot. Run the app locally for this view.");
    return r.json();
  }
  const res = await fetch(path, {
    headers: opts.body && !(opts.body instanceof FormData) ? { "Content-Type": "application/json" } : {},
    ...opts,
    body: opts.body && !(opts.body instanceof FormData) ? JSON.stringify(opts.body) : opts.body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || res.statusText);
  return data;
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Advisory links come from third-party feeds: only http(s) may become an href, never javascript: or data:.
const safeUrl = (u) => { try { const x = new URL(String(u), location.href); return /^https?:$/.test(x.protocol) ? x.href : "#"; } catch { return "#"; } };
const label = (key) => String(key).replace(/^(npm|pypi):/, "");

/* ---------- boot ---------- */
async function boot() {
  const status = await api("/api/status");
  const n = status.counts.nodes;
  $("#store-info").innerHTML = `Relate store <code>${esc(status.store)}</code><br>${Object.values(n).reduce((a, b) => a + b, 0).toLocaleString()} nodes · ${status.counts.relationships.toLocaleString()} relationships`;
  $("#agent-off").classList.toggle("hidden", status.agent || STATIC);
  if (STATIC) {
    $("#store-info").innerHTML += `<br><b style="color:var(--amber)">Static snapshot: real Relate in your browser</b>`;
    $("#tab-cypher").insertAdjacentHTML("afterbegin", `<p class="hint live-badge" id="live-badge"></p>`);
    setupKeyBox();
    startLive();
    showLiveBadge();
  }
  const projects = await api("/api/projects");
  const sel = $("#project");
  sel.innerHTML = projects.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.ecosystem)})</option>`).join("");
  const params = new URLSearchParams(location.search);
  if (params.get("vuln")) $("#intro")?.classList.add("hidden");  // a deep link goes straight to its advisory
  const spot = !params.get("project") && status.spotlight;
  const wanted = params.get("project") || spot?.project;
  if (projects.length) {
    await selectProject(wanted && projects.some((p) => p.id === wanted) ? wanted : projects[0].id, true);
    const asked = params.get("vuln");
    const known = asked && (state.vulns || []).some((v) => v.id === asked);
    const fallback = status.spotlight?.project === state.project ? status.spotlight : null;
    const vid = known ? asked : (asked ? fallback?.vuln : spot?.vuln);
    const intro = asked ? fallback : spot;
    if (vid) { await showVuln(vid); if (intro && !known) $("#detail")?.insertAdjacentHTML("afterbegin", `<div class="spotlight"><b>Start here.</b> ${esc(intro.why)}</div>`); }
    if (asked && !known) {
      if (!vid) tab("detail");
      $("#detail")?.insertAdjacentHTML("afterbegin", `<div class="notice">${esc(asked)} isn't an advisory in ${esc(state.project)}.${vid ? " Showing the suggested starting point instead." : " Pick one from the Vulnerabilities tab."}</div>`);
    }
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 30))));  // let the detail paint first
    await renderGraph();
    if (state.lit) highlightChains(...state.lit);
    // On wider screens the hero sits over the graph: fold it to its shortcut row so the chain shows.
    if (vid && !matchMedia("(max-width: 760px)").matches) $("#intro")?.classList.add("tucked");
  } else $("#summary").innerHTML = `<div class="empty">No projects yet. Use “Scan a project”.</div>`;
  renderExamples();
}

async function selectProject(pid, deferGraph = false) {
  state.project = pid;
  $("#project").value = pid;
  $("#openvex").href = STATIC ? staticPath(`/api/projects/${pid}/openvex`) : `/api/projects/${pid}/openvex`;
  $("#openvex").setAttribute("download", `${pid}.openvex.json`);
  history.replaceState(null, "", `?project=${encodeURIComponent(pid)}`);
  state.history = [];
  $("#chat").innerHTML = "";
  const [ov, vulns, plan] = await Promise.all([
    api(`/api/projects/${pid}`), api(`/api/projects/${pid}/vulns`), api(`/api/projects/${pid}/fix-plan`),
  ]);
  state.vulns = vulns;
  const decs = await api(`/api/projects/${pid}/decisions`).catch(() => []);
  const live = new Set(decs.filter((d) => !d.stale).map((d) => d.vuln));
  state.stale = decs.filter((d) => d.stale && !live.has(d.vuln)).map((d) => d.vuln);
  renderSummary(ov, vulns, plan);
  renderList();
  // On first load the caller draws the advisory detail before the graph: the layout blocks the
  // main thread for a few seconds on a slow laptop, and the detail only needs the static JSON.
  if (deferGraph) return;
  await renderGraph();
}

/* ---------- summary ---------- */
function uniqueBy(rows, key) { const s = new Set(); return rows.filter((r) => !s.has(r[key]) && s.add(r[key])); }

function renderSummary(ov, vulns, plan) {
  const f = ov.funnel;
  const uniq = uniqueBy(vulns, "id");
  const count = (lvl) => uniq.filter((v) => v.reach === lvl).length;
  const used = count("used"), reach = count("reachable"), tests = count("test-only"), cold = count("unreferenced");
  const total = uniq.length || 1;
  // need_person is what CI and OpenVEX enforce: an agent's "safe" call counts until a person signs it
  const attention = f.need_person ?? (f.affected + f.open + f.under_investigation);
  const pending = f.agent_safe_pending || 0;
  const step = (n, text, cls = "") => `<div class="step ${cls}"><span>${text}</span><b>${n}</b><div class="w"><i style="width:${(100 * n) / (f.advisories || 1)}%"></i></div></div>`;
  const seg = (n, cls) => `<i class="reach-${cls}" style="width:${(100 * n) / total}%"></i>`;
  const rc = ov.receipts;
  $("#summary").innerHTML = `
    <div class="bento">
      <div class="tile t-loud">
        <div class="headline">${attention}</div>
        <div class="headline-label">of <b>${f.advisories}</b> advisories still need you</div>
        <div class="loud-sub" title="${pending ? `includes ${pending} agent &quot;safe&quot; call${pending === 1 ? "" : "s"} waiting for your sign-off` : ""}">${f.affected} affected · ${attention - f.affected} unsettled</div>
      </div>
      <div class="tile t-pkg"><b>${ov.releases.toLocaleString()}</b><span>packages</span></div>
      <div class="tile t-dir"><b>${ov.direct}</b><span>direct deps</span></div>
      <div class="tile t-fun funnel">
        ${step(f.advisories, "Advisories matched")}
        ${step(f.tier1, "Cleared by rules")}
        ${step(f.tier2, "Symbol-checked, open")}
        ${step(f.agent, "Decided by the agent", "agent")}
        ${f.awaiting_review ? step(f.awaiting_review, "Awaiting your review") : ""}
        ${f.human ? step(f.human, "Decided by a person") : ""}
        ${step(f.affected, "Affected", "hot")}
        ${f.stale ? step(f.stale, "Stale decisions") : ""}
        ${rc?.citations ? `<p class="hint receipts${rc.failed.length ? " bad" : ""}" title="file:line citations re-checked against the stored source">${rc.verified}/${rc.citations} citations re-checked${rc.failed.length ? `, ${rc.failed.length} no longer hold` : ""}</p>` : ""}
      </div>
      <div class="tile t-rch">
        <h3>Reachability</h3>
        <div class="bar">${seg(used, "used")}${seg(reach, "reachable")}${seg(tests, "test-only")}${seg(cold, "unreferenced")}</div>
        <div class="bar-key"><span><i class="k-used"></i>${used} imported</span><span><i class="k-reachable"></i>${reach} via a package</span><span><i class="k-test-only"></i>${tests} tests</span><span><i class="k-unreferenced"></i>${cold} no path</span></div>
      </div>
      <div class="tile t-fix">
        <h3>Change one dependency</h3>
        ${plan.slice(0, 3).map((p) => `
          <div class="fix" data-pkg="${esc(p.dependency)}" tabindex="0" role="button" title="${p.exclusive} advisories come in only through it (${p.vulns} in total)">
            <span class="fix-name">${esc(p.dependency)}@${esc(p.version)}</span>
            <span class="fix-n">${p.exclusive}</span>
            <span class="fix-sub">of ${p.vulns} come only through it</span>
          </div>`).join("") || `<div class="empty">No vulnerable chains.</div>`}
      </div>
    </div>
  `;
  document.querySelectorAll(".fix").forEach((el) => {
    el.addEventListener("click", () => showPackage(el.dataset.pkg));
    el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showPackage(el.dataset.pkg); } });
  });
}

/* ---------- list ---------- */
function renderList() {
  const reach = $("#f-reach").value, sev = $("#f-sev").value, text = $("#f-text").value.toLowerCase(), vx = $("#f-vex").value;
  const stale = new Set(state.stale || []);
  const vexOk = (v) => !vx || (vx === "open" ? !v.vex : vx === "stale" ? stale.has(v.id) : v.vex?.status === vx);
  const rows = uniqueBy(state.vulns, "id").filter((v) =>
    vexOk(v) && (!reach || v.reach === reach) &&
    (!sev || (sev === "critical" ? v.severity === "critical" : SEV_RANK[v.severity] >= 3)) &&
    (!text || `${v.package} ${v.summary} ${v.id}`.toLowerCase().includes(text)));
  $("#vuln-list").innerHTML = rows.slice(0, 400).map((v) => `
    <div class="row" data-id="${esc(v.id)}" tabindex="0" role="button">
      <span class="rail reach-${esc(v.reach)}"></span>
      <span class="title">${esc(v.package)}@${esc(v.version)}: ${esc(v.summary)}</span>
      <span class="pill sev-${esc(v.severity)}">${esc(v.severity)}</span>
      <span class="meta">${esc(v.id)} · <span class="tag ${esc(v.reach)}">${REACH_LABEL[v.reach]}</span>${v.dev ? `<span class="tag">dev</span>` : ""}${v.vex ? ` <span class="vex ${esc(v.vex.status)}">${esc(v.vex.status.replace("_", " "))}</span> <span class="tier">${v.vex.tier === "human" ? "human" : "tier " + esc(v.vex.tier)}</span>` : ""} via ${esc((v.roots || []).slice(0, 3).join(", ") || "direct")}</span>
    </div>`).join("") || `<div class="empty">Nothing matches.</div>`;
  document.querySelectorAll(".row").forEach((el) => el.addEventListener("click", () => showVuln(el.dataset.id)));
}
["#f-vex", "#f-reach", "#f-sev"].forEach((s) => $(s).addEventListener("change", renderList));
$("#f-text").addEventListener("input", renderList);

/* ---------- graph ---------- */
const COLORS = { used: "#d4163a", reachable: "#f3f4f6", "test-only": "#a59b9c", unreferenced: "#a59b9c" };

async function renderGraph() {
  const g = await api(`/api/projects/${state.project}/graph`);
  const elements = [
    ...g.nodes.map((n) => ({ data: { ...n, color: n.kind === "vuln" ? COLORS[n.reach] : null } })),
    ...g.edges.map((e, i) => ({ data: { id: `e${i}`, ...e } })),
  ];
  if (state.cy) state.cy.destroy();
  state.cy = cytoscape({
    container: $("#cy"),
    elements,
    maxZoom: 1.8,
    minZoom: 0.15,
    style: [
      { selector: "node", style: { "background-color": "#7b6363", label: "data(label)", color: "#221010", "font-size": 9, "font-family": "JetBrains Mono, monospace", width: 10, height: 10, "text-valign": "bottom", "text-margin-y": 3, "text-background-color": "#f3f4f6", "text-background-opacity": 0.85, "text-background-padding": 1, "text-background-shape": "roundrectangle", "min-zoomed-font-size": 7 } },
      { selector: "node[kind='project']", style: { "background-color": "#221010", width: 26, height: 26, "font-size": 13, "font-weight": 700, color: "#221010" } },
      { selector: "node[kind='vuln']", style: { "background-color": "data(color)", shape: "diamond", width: 13, height: 13, label: "" } },
      { selector: "node[kind='vuln'][reach='used']", style: { width: 17, height: 17 } },
      { selector: "node[kind='vuln'][reach='reachable']", style: { "border-width": 2, "border-color": "#d4163a" } },
      { selector: "node[kind='file']", style: { "background-color": "#221010", shape: "round-rectangle", width: 12, height: 9, color: "#221010" } },
      { selector: "node[?dev]", style: { opacity: 0.55 } },
      { selector: "edge", style: { width: 1, "line-color": "#cac6c7", "curve-style": "bezier", "target-arrow-shape": "triangle", "target-arrow-color": "#cac6c7", "arrow-scale": 0.6 } },
      { selector: "edge[type='AFFECTS']", style: { "line-color": "#e8a9b5", "target-arrow-color": "#e8a9b5", "line-style": "dashed" } },
      { selector: "edge[type='IMPORTS']", style: { "line-color": "#9c8c8c", "target-arrow-color": "#9c8c8c" } },
      { selector: ".faded", style: { opacity: 0.12 } },
      { selector: "edge.hot", style: { "line-color": "#221010", "target-arrow-color": "#221010", width: 2.5, opacity: 1 } },
      { selector: "node.hot", style: { "background-color": "#c6e400", "border-width": 2, "border-color": "#221010", opacity: 1, "z-index": 10 } },
      { selector: "node.hot[kind='vuln'][reach='used']", style: { "background-color": "#d4163a" } },
      { selector: "node.twin", style: { "border-width": 3, "border-color": "#221010", opacity: 1, "z-index": 20, label: "data(label)", color: "#221010", "font-size": 11, "text-background-color": "#f3f4f6", "text-background-opacity": 0.85, "text-background-padding": 3 } },
    ],
    layout: { name: "cose", animate: false, nodeRepulsion: 14000, nodeOverlap: 20, idealEdgeLength: 54, numIter: 1200, randomize: true },
  });
  applyHideCold();
  state.cy.on("tap", "node", (evt) => {
    const d = evt.target.data();
    if (d.kind === "vuln") showVuln(d.id);
    else if (d.kind === "release") showPackage(d.label.replace(/@[^@]*$/, ""));
    else if (d.kind === "file") showFile(d.path);
  });
  state.cy.on("tap", (evt) => { if (evt.target === state.cy) state.cy.elements().removeClass("faded hot"); });
  // hovering a node marks its row in the list (details.js listens)
  state.cy.on("mouseover mouseout", "node", (evt) => dispatchEvent(new CustomEvent("vex:hover", { detail: evt.type === "mouseover" ? evt.target.id() : null })));
}

// The legend chips are filters: each hides one kind of node in the graph (2D and 3D).
// "Not referenced" is the old "Hide unreferenced" checkbox, which stays as its state.
const kindOf = (d) => d.kind === "vuln" ? (d.reach === "used" || d.reach === "reachable" ? d.reach : "cold") : d.kind;
function hiddenKinds() {
  const off = new Set([...document.querySelectorAll(".chip[aria-pressed='false']")].map((c) => c.dataset.kind));
  if ($("#hide-cold").checked) off.add("cold");
  return off;
}
function applyHideCold() {
  if (!state.cy) return;
  const off = hiddenKinds();
  state.cy.batch(() => {
    state.cy.nodes().forEach((n) => n.style("display", n.data("kind") !== "project" && off.has(kindOf(n.data())) ? "none" : "element"));
  });
  dispatchEvent(new CustomEvent("vex:filter"));
}
$("#hide-cold").addEventListener("change", () => {
  const chip = document.querySelector('.chip[data-kind="cold"]');
  if (chip) chip.setAttribute("aria-pressed", String(!$("#hide-cold").checked));
  applyHideCold();
});
document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
  const on = c.getAttribute("aria-pressed") !== "false";
  c.setAttribute("aria-pressed", String(!on));
  if (c.dataset.kind === "cold") $("#hide-cold").checked = on;
  applyHideCold();
}));
$("#fit").addEventListener("click", () => state.cy && state.cy.fit(undefined, 30));

function highlightChains(chains, extraIds = []) {
  state.lit = [chains, extraIds];
  const cy = state.cy;
  if (!cy) return;
  cy.elements().removeClass("hot").addClass("faded");
  const ids = new Set(extraIds);
  for (const ch of chains) {
    ch.forEach((id) => ids.add(id));
    for (let i = 0; i < ch.length - 1; i++) cy.edges(`[source="${CSS.escape(ch[i])}"][target="${CSS.escape(ch[i + 1])}"]`).removeClass("faded").addClass("hot");
  }
  ids.forEach((id) => {
    const n = cy.getElementById(id);
    n.removeClass("faded").addClass("hot");
    n.connectedEdges().filter((e) => ids.has(e.source().id()) && ids.has(e.target().id())).removeClass("faded");
  });
  // Frame the shortest chains (the ones the detail panel lists first), not every
  // tooling chain, so the labels stay readable.
  const near = new Set(extraIds.slice(0, 1));
  chains.slice(0, 3).forEach((ch) => ch.forEach((id) => near.add(id)));
  const frame = cy.collection([...near].map((id) => cy.getElementById(id)).filter((n) => n.length));
  const target = frame.length > 1 ? frame : cy.elements(".hot");
  // The header and legend sit over the top of the canvas: frame, then nudge down below them.
  if (target.length) cy.animate({ fit: { eles: target, padding: 90 }, duration: 350, complete: () => cy.panBy({ x: 0, y: 34 }) });
}

/* ---------- detail ---------- */
function tab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("on", t.id === `tab-${name}`));
}
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => tab(b.dataset.tab)));

function chainHtml(ch, hotLast = true) {
  return `<div class="chain">${ch.map((k, i) => `<span class="${hotLast && i === ch.length - 1 ? "hot" : ""}">${esc(label(k))}</span>`).join('<span class="arrow">→</span>')}</div>`;
}

async function showVuln(vid) {
  state.vuln = vid;
  history.replaceState(null, "", `?project=${encodeURIComponent(state.project)}&vuln=${encodeURIComponent(vid)}`);
  tab("detail");
  $("#detail").innerHTML = `<div class="empty">Loading ${esc(vid)}…</div>`;
  const pid = state.project;
  let d, sim;
  try {
    [d, sim] = await Promise.all([api(`/api/projects/${pid}/vulns/${encodeURIComponent(vid)}`), api(`/api/similar?vid=${encodeURIComponent(vid)}`).catch(() => [])]);
  } catch (e) {
    $("#detail").innerHTML = `<div class="notice">${esc(vid)} isn't an advisory in ${esc(pid)} (${esc(e.message)}).</div>`;
    return;
  }
  const r = d.reachability || { level: "unreferenced", direct_files: [], via: [], symbol_hits: [] };
  const pkg = d.chains[0] ? label(d.chains[0][d.chains[0].length - 1]).replace(/@[^@]*$/, "") : null;
  const usage = pkg ? await api(`/api/projects/${pid}/usage?package=${encodeURIComponent(pkg)}`) : { files: [] };
  const appFiles = usage.files.filter((f) => !f.test);
  const byName = appFiles.length && appFiles.every((f) => f.symbols.every((s) => s.startsWith("("))) ? appFiles.map((f) => esc(f.path)).slice(0, 3).join(", ") : "";
  const reachText = {
    used: byName ? `Your code never <code>import</code>s <b>${esc(pkg)}</b>, but names it in config (${byName}), so the framework loads it at runtime. A plain import check would call this safe.` : `Your code imports <b>${esc(pkg)}</b> directly${r.symbol_hits.length ? ` and touches <code>${r.symbol_hits.map(esc).join("</code>, <code>")}</code>, which the advisory names` : ""}.`,
    reachable: `Your code does not import ${esc(pkg)} itself, but it imports ${r.via.map((v) => `<b>${esc(v.package)}</b>`).join(", ")}, which depend${r.via.length === 1 ? "s" : ""} on it.`,
    "test-only": `Only test files or build tooling import ${esc(pkg)} or the packages that pull it in.`,
    unreferenced: `No source file imports ${esc(pkg)} or anything on the chains that pull it in. It likely ships with build or dev tooling.`,
  }[r.level];
  $("#detail").innerHTML = `
    <p><span class="pill sev-${esc(d.severity)}">${esc(d.severity)}</span> ${d.score ? `CVSS ${esc(d.score)}` : ""} <span class="tag ${esc(r.level)}">${REACH_LABEL[r.level]}</span></p>
    <h3>${esc(d.summary)}</h3>
    <p class="mono">${esc(d.id)} ${(d.aliases || []).map(esc).join(" ")} · <a href="${esc(safeUrl(d.url))}" target="_blank" rel="noopener noreferrer">advisory</a> · <button class="linkbtn" id="copy-link" type="button">copy link to this</button></p>
    <p class="hint">Affected: ${esc(d.affected_range)}${d.fixed_in?.length ? ` · fixed in ${d.fixed_in.map(esc).join(", ")}` : ""} · ${(d.cwes || []).map((c) => `<span class="tag">${esc(c)}</span>`).join("")}</p>
    <h4>Does your code reach it?</h4>
    <div class="reach-box ${esc(r.level)}">${reachText}</div>
    ${usage.files.filter((f) => !f.test).slice(0, 3).map((f) => `<p class="mono" style="margin-top:8px">${esc(f.path)} · uses ${f.symbols.slice(0, 8).map(esc).join(", ")}</p>${f.snippets.slice(0, 1).map((s) => `<pre class="code">${esc(s.code)}</pre>`).join("")}`).join("")}
    <h4>How it gets in (${d.chains.length} shortest chain${d.chains.length === 1 ? "" : "s"})</h4>
    ${d.chains.map((c) => chainHtml(c)).join("") || `<p class="hint">No chain found.</p>`}
    <h4>VEX decisions</h4>
    ${d.decisions.map((t) => {
      const overturned = t.review === "rejected" || t.review === "refuted";
      return `<div class="decision${overturned ? " overturned" : ""}"><span class="vex ${t.stale || overturned ? "stale" : esc(t.status)}">${esc(t.status.replace("_", " "))}</span> <span class="tier">${t.tier === "human" ? "human" : "tier " + esc(t.tier)}${t.justification ? " · " + esc(t.justification) : ""}</span>${t.stale ? ` <span class="tag">stale: decided on ${esc(label(t.release))}</span>` : ""}${t.review ? ` <span class="tag review-${esc(t.review)}">${esc(REVIEW_LABEL[t.review] || t.review)}</span>` : ""}
      <div>${esc(t.impact_statement || "")}${t.action_statement ? ` <b>Action:</b> ${esc(t.action_statement)}` : ""}</div>
      ${t.evidence.map((e) => `<div class="mono">evidence: ${esc(e.path)}:${esc(e.line)}</div>`).join("")}
      ${(t.arguments || []).filter((a) => !(a.role === "defender" && a.claim === t.impact_statement)).sort((a, b) => (a.role === "defender" ? 0 : 1) - (b.role === "defender" ? 0 : 1) || (a.at || "").localeCompare(b.at || "")).map((a) => `<div class="argument ${esc(a.role)}${a.sustained && a.role === "skeptic" ? " sustained" : ""}"><b>${a.role === "skeptic" ? (a.sustained ? "Skeptic: objection sustained" : "Skeptic: no valid objection") : "Defence"}</b> ${esc(a.claim)}${a.path ? ` <span class="mono">${esc(a.path)}:${esc(a.line)}</span>` : ""}</div>`).join("")}
      ${t.review_reason && t.review !== "refuted" ? `<div class="hint">Review: ${esc(t.review_reason)} (${esc(t.reviewer || "")})</div>` : ""}
      ${t.audit ? `<div class="hint">Second check (${esc(t.audit_by || "")}): <b>${t.audit === "agrees" ? "agrees" : "disagrees"}</b>. ${esc(t.audit_reason || "")} Evidence for the reviewer, not a sign-off.</div>` : ""}
      ${(t.review === "proposed" || t.review === "needs_rereview") && !t.stale ? `<div class="review-actions" data-id="${esc(t.id)}"><input placeholder="Reason (required to reject)"><button class="btn small" data-v="approved">Approve</button><button class="btn small" data-v="rejected">Reject</button></div>` : ""}
      <div class="who">${esc(t.author)}${t.model ? " · " + esc(t.model) : ""}${t.prompt_hash ? " · prompt " + esc(t.prompt_hash) : ""} · ${esc(t.created_at)}</div></div>`;
    }).join("") || `<p class="hint">No decision yet: it sits in the inbox and counts as open.</p>`}
    <form class="triage-form" id="triage-form">
      <select name="status"><option value="affected">affected</option><option value="not_affected">not affected</option><option value="under_investigation">under investigation</option></select>
      <select name="justification"><option value="">justification (for not affected)</option><option>vulnerable_code_not_present</option><option>vulnerable_code_not_in_execute_path</option><option>vulnerable_code_cannot_be_controlled_by_adversary</option><option>inline_mitigations_already_exist</option><option>component_not_present</option></select>
      <input class="full" name="note" placeholder="Why? (impact statement, or the fix for affected)" required>
      <input name="path" placeholder="evidence file (optional)" value="${esc(usage.files.find((f) => !f.test)?.path || "")}">
      <input name="line" placeholder="line" value="${esc(usage.files.find((f) => !f.test)?.lines?.[0] || "")}">
      <button class="btn small full">Record decision</button>
    </form>
    <h4>What if we upgrade ${esc(pkg)}?</h4>
    <div class="sim"><input id="sim-ver" value="${esc((d.fixed_in || [])[0] || (d.affected_range.match(/<\s*([0-9][\w.\-]*)\s*$/) || [])[1] || "")}" placeholder="version"><button class="btn small" id="sim-go">Simulate</button><span class="hint">Runs in a Relate transaction, then rolls back.</span></div>
    <div id="sim-out"></div>
    <p><button class="linkish" id="show-cypher">Show the Cypher behind this view</button></p>
    <h4>Same bug class elsewhere (vector search)</h4>
    ${sim.map((s) => `<div class="decision"><span class="pill sev-${esc(s.severity)}">${esc(s.severity)}</span> ${esc(s.summary)} <div class="who">${esc(s.id)} · ${s.packages.map(esc).join(", ")} · in ${s.projects.map(esc).join(", ") || "no scanned project"} · score ${s.score.toFixed(2)}</div></div>`).join("")}
  `;
  document.querySelectorAll(".review-actions").forEach((box) => box.querySelectorAll("button").forEach((b) => b.addEventListener("click", async () => {
    try {
      const r = await api(`/api/decisions/${box.dataset.id}/review`, { method: "POST", body: { verdict: b.dataset.v, reason: box.querySelector("input").value } });
      await selectProject(pid);
      await showVuln(vid);
      if (r.tainted?.length) $("#detail").insertAdjacentHTML("afterbegin", `<div class="notice">${r.tainted.length} later decision${r.tainted.length === 1 ? "" : "s"} leaned on the one you rejected (through the graph's INFORMED_BY edges) and ${r.tainted.length === 1 ? "is" : "are"} back for review.</div>`);
    } catch (err) { alertInline(err.message); }
  })));
  $("#copy-link").addEventListener("click", async (e) => {
    try { await navigator.clipboard.writeText(location.href); e.target.textContent = "link copied"; }
    catch { e.target.textContent = location.href; }
  });
  $("#triage-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const st = f.get("status");
    try {
      await api("/api/decisions", { method: "POST", body: { project: pid, vuln: vid, status: st, justification: f.get("justification") || null,
        impact_statement: st === "affected" ? "" : f.get("note"), action_statement: st === "affected" ? f.get("note") : "",
        evidence_path: f.get("path") || null, evidence_line: Number(f.get("line")) || null } });
      await selectProject(pid);
      showVuln(vid);
    } catch (err) { alertInline(err.message); }
  });
  $("#sim-go").addEventListener("click", async () => {
    const ver = $("#sim-ver").value.trim();
    if (!VERSION_RE.test(ver)) { $("#sim-out").innerHTML = `<p class="hint">Not a version number. Try something like 6.5.3.</p>`; return; }
    try {
      const r = await api(`/api/projects/${pid}/simulate?package=${encodeURIComponent(pkg)}&version=${encodeURIComponent(ver)}`);
      $("#sim-out").innerHTML = simHtml(r);
    } catch (err) { $("#sim-out").innerHTML = `<p class="hint">${esc(err.message)}</p>`; }
  });
  $("#show-cypher").addEventListener("click", () => {
    const lit = (x) => String(x).replace(/[\\']/g, "\\$&").replace(/[\r\n]/g, " ");  // ids come from the URL: keep them inside the quotes
    const [qp, qv] = [lit(pid), lit(vid)];
    $("#query").value = `// How ${qv.replace(/[*/]/g, "")} reaches ${qp}, and which of our files import anything on the way
MATCH (proj:Project {id: '${qp}'})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln {id: '${qv}'})
MATCH path = SHORTEST 5 (proj)-[:DEPENDS_ON {project: '${qp}'}]->{1,13}(r)  // breadth-first: never enumerates every path
WHERE all(n IN nodes(path) WHERE single(m IN nodes(path) WHERE m = n))  // lockfiles have cycles: no revisits
WITH v, path ORDER BY length(path) LIMIT 5
UNWIND nodes(path) AS hop
OPTIONAL MATCH (hop)-[:VERSION_OF]->(:Package)<-[i:IMPORTS]-(f:SourceFile)<-[:HAS_FILE]-(:Project {id: '${qp}'})
RETURN [n IN nodes(path) | coalesce(n.name + '@' + n.version, n.id)] AS chain,
       hop.name AS package, collect(DISTINCT f.path + ':' + toString(i.lines[0]))[0..3] AS imported_at`;
    tab("cypher");
    runCypher();
  });
  highlightChains(d.chains, [d.id, ...usage.files.filter((f) => !f.test).map((f) => "file:" + f.path)]);
}

// What-if upgrade as a before / after: the project's advisory count either side of the bump, what
// clears, what still applies, which recorded decisions would go stale, and proof it rolled back.
function simHtml(r) {
  const n = (x) => Number(x) || 0, before = n(r.vulns_before), after = n(r.vulns_after), max = Math.max(before, after, 1);
  const ids = (xs, cls) => xs.slice(0, 12).map((x) => `<li class="${cls}">${esc(typeof x === "string" ? x : `${x.vuln} (${String(x.status || "").replace("_", " ")})`)}</li>`).join("") + (xs.length > 12 ? `<li class="more">+${xs.length - 12} more</li>` : "");
  const bar = (label, v, cls) => `<div class="ba-row ${cls}"><span>${label}</span><i><b style="width:${(100 * v) / max}%"></b></i><em>${v}</em></div>`;
  return `<div class="sim-ba">
    <div class="ba-head"><code>${esc(r.package)}@${esc(r.from)}</code><span aria-hidden="true">→</span><code class="to">${esc(r.package)}@${esc(r.to)}</code></div>
    <div class="ba-bars">${bar("Before", before, "before")}${bar("After", after, "after")}${before !== after ? `<div class="ba-delta">${after < before ? "−" : "+"}${Math.abs(before - after)} advisories for ${esc(state.project)}</div>` : ""}</div>
    <p class="ba-sum">Clears <b>${r.cleared.length}</b> advisor${r.cleared.length === 1 ? "y" : "ies"} on this package, ${r.still_affecting.length} still apply. ${r.decisions_that_go_stale.length ? `<b>${r.decisions_that_go_stale.length}</b> recorded decision${r.decisions_that_go_stale.length === 1 ? "" : "s"} would go stale and return to the queue.` : "No recorded decision goes stale."}${r.cleared.length > before - after ? ` The project total ${before === after ? "holds" : `drops by only ${before - after}`}: other installed copies of ${esc(r.package)} still carry ${before === after ? "them" : "some of them"}.` : ""}</p>
    <div class="ba-lists">
      ${r.cleared.length ? `<div><h5>Cleared</h5><ul>${ids(r.cleared, "gone")}</ul></div>` : ""}
      ${r.still_affecting.length ? `<div><h5>Still applies</h5><ul>${ids(r.still_affecting, "still")}</ul></div>` : ""}
      ${r.decisions_that_go_stale.length ? `<div><h5>Goes stale</h5><ul>${ids(r.decisions_that_go_stale, "stale")}</ul></div>` : ""}
    </div>
    <p class="ba-proof">${r.live ? `Ran live in Relate WASM in this tab: <code>begin()</code>, rewrite the graph, measure, <code>rollback()</code> in ${n(r.ms)} ms.${r.rolled_back === false ? " The rollback check did not match: reload the page." : " Nothing was saved."}` : "Ran in a Relate transaction and rolled back. Nothing was saved."}</p>
  </div>`;
}

async function showPackage(name) {
  tab("detail");
  const pid = state.project;
  const [why, dep, usage] = await Promise.all([
    api(`/api/projects/${pid}/why?package=${encodeURIComponent(name)}`),
    api(`/api/projects/${pid}/dependents?package=${encodeURIComponent(name)}`),
    api(`/api/projects/${pid}/usage?package=${encodeURIComponent(name)}`),
  ]);
  const vulns = uniqueBy(state.vulns.filter((v) => v.package === name || (v.roots || []).includes(name)), "id");
  $("#detail").innerHTML = `
    <h3>${esc(name)}</h3>
    <h4>Why is it installed?</h4>
    ${why.chains.map((c) => chainHtml(c)).join("") || `<p class="hint">Not installed in this project.</p>`}
    <h4>Blast radius if it were compromised</h4>
    ${dep.releases.map((r) => `<p><code>${esc(label(r.release))}</code>: ${r.transitive_dependents} packages depend on it; it reaches your direct dependencies ${r.direct_dependencies_affected.map((x) => `<b>${esc(x)}</b>`).join(", ") || "none"}.</p>`).join("")}
    <h4>Where your code uses it</h4>
    ${usage.files.map((f) => `<p class="mono">${esc(f.path)}${f.test ? " (test)" : ""} · ${f.symbols.slice(0, 10).map(esc).join(", ")}</p>`).join("") || `<p class="hint">No source file imports it directly.</p>`}
    <h4>Vulnerabilities in or through it (${vulns.length})</h4>
    ${vulns.slice(0, 40).map((v) => `<div class="row" data-id="${esc(v.id)}" tabindex="0" role="button"><span class="rail reach-${esc(v.reach)}"></span><span class="title">${esc(v.package)}: ${esc(v.summary)}</span><span class="pill sev-${esc(v.severity)}">${esc(v.severity)}</span></div>`).join("")}
  `;
  $("#detail").querySelectorAll(".row").forEach((el) => el.addEventListener("click", () => showVuln(el.dataset.id)));
  highlightChains(why.chains, usage.files.map((f) => "file:" + f.path));
}

async function showFile(path) {
  tab("detail");
  const pid = state.project;
  const rows = await api("/api/cypher", { method: "POST", body: { query: "MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path})-[i:IMPORTS]->(pk:Package) RETURN pk.name AS package, i.symbols AS symbols, i.lines AS lines", params: { pid, path } } });
  $("#detail").innerHTML = `<h3 class="mono">${esc(path)}</h3><h4>Imports</h4>${rows.rows.map((r) => `<p><b class="fix-name" style="cursor:pointer" data-pkg="${esc(r.package)}">${esc(r.package)}</b> line ${esc((r.lines || []).join(", "))} · ${r.symbols.slice(0, 12).map(esc).join(", ")}</p>`).join("")}`;
  $("#detail").querySelectorAll("[data-pkg]").forEach((el) => el.addEventListener("click", () => showPackage(el.dataset.pkg)));
}

function alertInline(msg) { const el = document.createElement("p"); el.className = "hint"; el.style.color = "var(--fault)"; el.textContent = msg; $("#detail").prepend(el); }

/* ---------- upgrade plan ---------- */
$("#show-plan").addEventListener("click", async () => {
  tab("detail");
  const plan = await api(`/api/projects/${state.project}/upgrade-plan`);
  $("#detail").innerHTML = `<h3>Safe upgrade plan</h3><p class="hint">The minimum bumps that clear every advisory still open or affected. Advisories decided not affected are left out.</p>
    ${plan.slice(0, 40).map((p) => `<div class="plan-row"><b>${esc(p.action)}</b><div class="hint">${esc(p.package)}@${esc(p.installed)} · clears ${p.clears.length}${p.severe ? `, ${p.severe} high or critical` : ""}${p.unknown_fix.length ? ` · ${p.unknown_fix.length} with no fixed release named` : ""}${p.via.length ? ` · pulled in by ${p.via.map(esc).join(", ")}` : ""}</div></div>`).join("") || `<p class="hint">Nothing left to fix.</p>`}`;
});

/* ---------- agent ---------- */
function addMsg(cls, html) {
  const el = document.createElement("div");
  el.className = `msg ${cls}`;
  el.innerHTML = html;
  $("#chat").appendChild(el);
  el.scrollIntoView({ block: "end" });
  return el;
}
// The agent's run as a timeline: one row per tool call (agent or skeptic), the advisory it is
// working on as a divider, decisions marked, and the Cypher each call ran on Relate folded under it.
const TOOL_ARG = (inp) => Object.entries(inp || {}).filter(([k]) => !["project", "impact_statement", "claim", "action_statement"].includes(k))
  .map(([k, v]) => (typeof v === "string" ? v : `${k} ${JSON.stringify(v)}`)).join(" · ").replace(/\s+/g, " ").slice(0, 120);
function stepHtml(t) {
  const skeptic = t.tool.startsWith("skeptic:"), tool = t.tool.replace(/^skeptic:/, ""), inp = t.input || {};
  const qs = t.cypher || [], arg = TOOL_ARG(inp);
  const verdict = tool === "record_vex_decision" && inp.status ? `<span class="vex ${esc(inp.status)}">${esc(String(inp.status).replace("_", " "))}</span>`
    : tool === "file_objection" ? `<span class="vex ${inp.sustained ? "affected" : "not_affected"}">${inp.sustained ? "objection sustained" : "no valid objection"}</span>` : "";
  const why = inp.impact_statement || inp.claim || inp.action_statement || "";
  return `<li class="tl-step${skeptic ? " skeptic" : ""}${verdict ? " tl-dec" : ""}">
    <div class="tl-head"><span class="tl-who">${skeptic ? "skeptic" : "agent"}</span><b class="tl-tool">${esc(tool)}</b>${qs.length ? `<span class="cy-tag">${qs.length} Cypher</span>` : ""}${verdict}</div>
    ${arg ? `<div class="tl-arg">${esc(arg)}</div>` : ""}${why ? `<div class="tl-why">${esc(String(why).slice(0, 320))}${String(why).length > 320 ? "…" : ""}</div>` : ""}
    ${qs.length ? `<details class="tl-cy"><summary>The Cypher it ran</summary>${qs.map((q) => `<pre class="plan">${esc(q)}</pre>`).join("")}</details>` : ""}</li>`;
}
const cypherLine = (q) => `<li class="tl-step tl-q"><details class="tl-cy"><summary><span class="cy-tag">Cypher</span> ${esc(q.trim().split("\n")[0].slice(0, 110))}</summary><pre class="plan">${esc(q.trim())}</pre></details></li>`;
function traceHtml(trace) {
  if (!trace?.length) return "";
  const nq = trace.reduce((n, t) => n + (t.cypher?.length || 0), 0);
  const head = `<div class="trace-head">${trace.length} tool calls by the agent${trace.some((t) => t.tool.startsWith("skeptic:")) ? " and the skeptic" : ""}, running ${nq} Cypher queries on the Relate graph.</div>`;
  let vuln = "", rows = "";
  for (const t of trace) {
    const v = t.input?.vuln_id || "";
    if (v && v !== vuln) { vuln = v; rows += `<li class="tl-vuln"><span>${esc(v)}</span></li>`; }
    rows += stepHtml(t);
  }
  return `<div class="trace">${head}<ol class="tl">${rows}</ol></div>`;
}
// A recorded run plays back step by step, so it reads like the agent working; Pause and Show all
// hand control back. Reduced motion, or a short run, shows everything at once.
function playTrace(box) {
  const steps = [...box.querySelectorAll(".tl > li")], answer = box.querySelector(".answer");
  if (steps.length < 6 || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const calls = steps.filter((s) => s.classList.contains("tl-step")).length;
  const bar = document.createElement("div");
  bar.className = "tl-player";
  bar.innerHTML = `<button type="button" class="btn small ghost tl-pause" aria-pressed="false">Pause</button><button type="button" class="btn small ghost tl-all">Skip to answer</button><span class="tl-count" aria-live="off"></span><i class="tl-prog" aria-hidden="true"><b></b></i>`;
  box.querySelector(".tl").before(bar);
  steps.forEach((s) => { s.hidden = true; });
  if (answer) answer.hidden = true;
  const [pause, all] = bar.querySelectorAll("button"), count = bar.querySelector(".tl-count"), prog = bar.querySelector(".tl-prog b");
  let i = 0, n = 0, timer = 0, paused = false;
  const finish = () => {
    clearTimeout(timer); i = steps.length;
    steps.forEach((s) => { s.hidden = false; });
    if (answer) answer.hidden = false;
    bar.classList.add("done"); pause.disabled = all.disabled = true;
    count.textContent = `${calls} tool calls`; prog.style.width = "100%";
    if (answer) { answer.classList.add("tl-in"); answer.scrollIntoView({ block: "start", behavior: "smooth" }); }
  };
  const next = () => {
    if (paused) return;
    if (i >= steps.length) return finish();
    const s = steps[i++];
    s.hidden = false; s.classList.add("tl-in");
    if (s.classList.contains("tl-step")) n++;
    count.textContent = `${n} / ${calls} tool calls`; prog.style.width = `${(100 * i) / steps.length}%`;
    s.scrollIntoView({ block: "nearest" });
    timer = setTimeout(next, s.classList.contains("tl-vuln") ? 420 : s.classList.contains("tl-dec") ? 520 : 190);
  };
  pause.addEventListener("click", () => { paused = !paused; pause.textContent = paused ? "Play" : "Pause"; pause.setAttribute("aria-pressed", String(paused)); if (!paused) next(); else clearTimeout(timer); });
  all.addEventListener("click", finish);
  next();
}
async function runAgent(path, body, question) {
  if (STATIC && live.key) return runLiveAgent(body, question);
  addMsg("user", esc(question));
  const pending = addMsg("bot", "Working through the graph…");
  try {
    const r = await api(path, { method: "POST", body });
    pending.innerHTML = (r.replay ? `<span class="replay">Recorded run from ${esc(r.at)} (${esc(r.model || "")}).${STATIC ? " Paste your key above to run it live in this tab." : " Add a key to run it live."}</span>` : "") + traceHtml(r.trace) + `<div class="answer">${md(r.answer)}</div>`;
    if (r.replay) playTrace(pending);
    state.history.push({ role: "user", content: question }, { role: "assistant", content: r.answer });
    if (!r.replay && r.trace?.some((t) => t.tool === "record_vex_decision")) await selectProject(state.project);
  } catch (e) {
    pending.classList.add("err");
    pending.textContent = e.message;
  }
}

/* On Pages: Claude runs from this tab with the judge's own key; its tools are Cypher on the in-browser Relate graph. */
function setupKeyBox() {
  $("#tab-agent").insertAdjacentHTML("afterbegin", `<div class="notice keybox">
    <b>Run the agent live, here.</b> Paste your own Anthropic API key: Claude then triages from this tab, and every tool call is Cypher on the Relate graph running in your browser. The key stays in this tab's memory (never stored) and goes only to api.anthropic.com. Without a key you see the recorded run.
    <div class="keyrow"><input id="api-key" type="password" placeholder="sk-ant-..." autocomplete="off">
    <select id="api-model"><option value="claude-sonnet-5-5">Sonnet 5.5 (cheaper)</option><option value="claude-opus-5-5">Opus 5.5</option></select>
    <button class="btn small" id="key-go">Use key</button></div><div class="hint" id="key-state"></div></div>`);
  $("#key-go").addEventListener("click", () => {
    const k = $("#api-key").value.trim();
    live.key = k || null;
    live.model = $("#api-model").value;
    $("#api-key").value = "";
    $("#key-state").textContent = live.key
      ? `Key set for this tab (${live.model}). "Run the triage agent" now triages the advisory you have open, or the 3 most severe undecided ones. A run costs a few cents.`
      : "Key cleared.";
  });
  $("#api-model").addEventListener("change", () => { live.model = $("#api-model").value; });
}
async function runLiveAgent(body, question) {
  if (live.state === "loading") await new Promise((r) => live.readyWaiters.push(r));
  if (live.state !== "ready") { addMsg("bot err", "The live agent needs Relate WASM, which couldn't start in this browser. Try a current Chrome or Edge; the recorded run is still available without a key."); return; }
  const pid = state.project;
  let vulns = null;
  if (!body.question) {
    if (state.vuln) vulns = [state.vuln];
    else {
      const open = await liveQuery(`MATCH (p:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        WHERE NOT EXISTS { MATCH (x:VexDecision)-[:ASSESSES]->(v), (x)-[:FOR]->(p) }
        RETURN DISTINCT v.id AS id, CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'moderate' THEN 2 ELSE 3 END AS rank
        ORDER BY rank, id LIMIT 3`, { pid });
      vulns = open.rows.map((r) => r.id);
    }
    question = `Triage ${vulns.join(", ")} in ${pid}, live`;
  }
  addMsg("user", esc(question));
  const pending = addMsg("bot", `<span class="replay">Running live in this tab: ${esc(live.model)} with your key, tools on the Relate WASM graph.</span><div class="trace"><ol class="tl"></ol></div><div class="hint live-cost"></div>`);
  const traceEl = pending.querySelector(".trace .tl");
  const costEl = pending.querySelector(".live-cost");
  try {
    const { runBrowserAgent } = await import("./browser-agent.js");
    const r = await runBrowserAgent({
      apiKey: live.key, model: live.model, project: pid, vulns, question: body.question || null,
      cypher: (query, params) => { traceEl.insertAdjacentHTML("beforeend", cypherLine(query)); return liveCall({ query, params }); },
      write: (project, vuln, decision) => liveCall({ op: "record", pid: project, vuln, decision }),
      onStep: (s) => {
        if (s.tool) {
          const v = s.input?.vuln_id;
          if (v && v !== traceEl.dataset.vuln) { traceEl.dataset.vuln = v; traceEl.insertAdjacentHTML("beforeend", `<li class="tl-vuln"><span>${esc(v)}</span></li>`); }
          traceEl.insertAdjacentHTML("beforeend", stepHtml(s));
          pending.scrollIntoView({ block: "end" });
        }
        if (s.usage) {
          const inTok = (s.usage.input_tokens || 0) + (s.usage.cache_read_input_tokens || 0) + (s.usage.cache_creation_input_tokens || 0);
          costEl.textContent = `${inTok.toLocaleString()} input / ${(s.usage.output_tokens || 0).toLocaleString()} output tokens, about $${(s.cost || 0).toFixed(2)} on your key`;
        }
      },
    });
    pending.insertAdjacentHTML("beforeend", `<div class="answer">${md(r.answer)}</div>`);
    if (r.trace.some((t) => t.tool === "record_vex_decision")) {
      pending.insertAdjacentHTML("beforeend", `<p><button class="linkish see-decisions">See the decisions it recorded, in Cypher</button></p>`);
      pending.querySelector(".see-decisions").addEventListener("click", () => {
        $("#query").value = `MATCH (x:VexDecision {session: 'browser'})-[:ASSESSES]->(v:Vuln)
OPTIONAL MATCH (x)-[e:EVIDENCE]->(f:SourceFile)
OPTIONAL MATCH (x)-[:INFORMED_BY]->(prior:VexDecision)
RETURN v.id, x.status, x.justification, x.impact_statement, f.path + ':' + toString(e.line) AS evidence,
       count(prior) AS informed_by, x.model, x.created_at
ORDER BY x.created_at DESC LIMIT 25`;
        tab("cypher");
        runCypher();
      });
    }
    state.history.push({ role: "user", content: question }, { role: "assistant", content: r.answer });
  } catch (e) {
    pending.classList.add("err");
    pending.insertAdjacentHTML("beforeend", `<div>${esc(e.status === 401 ? "The API rejected that key (401)." : e.message)}</div>`);
  }
}
$("#ask").addEventListener("submit", (e) => {
  e.preventDefault();
  const q = $("#question").value.trim();
  if (!q) return;
  $("#question").value = "";
  runAgent("/api/agent/ask", { question: q, project: state.project, history: state.history }, q);
});
$("#auto-triage").addEventListener("click", async (e) => {
  e.target.disabled = true;
  await runAgent("/api/agent/triage", { project: state.project, n: 8 }, `Auto-triage ${state.project}`);
  e.target.disabled = false;
});

/* ---------- cypher ---------- */
const EXAMPLES = [
  ["Vulns your code imports", `MATCH (p:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[:IMPORTS]->(pk:Package)<-[:VERSION_OF]-(r:Release)<-[:AFFECTS]-(v:Vuln)
WHERE NOT f.test AND (p)-[:INCLUDES]->(r)
RETURN v.id, v.severity, r.name + '@' + r.version AS release, collect(DISTINCT f.path)[0..3] AS files
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'moderate' THEN 2 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, v.id LIMIT 25`],
  ["Deepest vulnerable chains", `MATCH (p:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
MATCH path = shortestPath((p)-[:DEPENDS_ON*..13]->(r))
WHERE all(e IN relationships(path) WHERE e.project = $pid)
RETURN v.id, length(path) AS depth, [n IN nodes(path) | coalesce(n.name, n.id)] AS chain
ORDER BY depth DESC LIMIT 10`],
  ["Maintainers with most reach", `MATCH (p:Project {id: $pid})-[:INCLUDES]->(r:Release)-[:VERSION_OF]->(:Package)-[:MAINTAINED_BY]->(m:Maintainer)
RETURN m.name, count(DISTINCT r) AS packages ORDER BY packages DESC LIMIT 15`],
  ["Bug classes across projects", `MATCH (p:Project)-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)-[:CLASSIFIED_AS]->(w:Weakness)
RETURN w.id, count(DISTINCT v) AS vulns, collect(DISTINCT p.id) AS projects ORDER BY vulns DESC LIMIT 15`],
  ["Licenses in use", `MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release)
RETURN coalesce(r.license, 'unknown') AS license, count(*) AS n ORDER BY n DESC LIMIT 15`],
  ["VEX decisions + evidence", `MATCH (x:VexDecision)-[:FOR]->(p:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
OPTIONAL MATCH (x)-[e:EVIDENCE]->(f:SourceFile)
OPTIONAL MATCH (x)-[:FOR_VERSION]->(r:Release)
RETURN v.id, x.status, x.tier, x.author, f.path + ':' + toString(e.line) AS evidence,
       NOT (p)-[:INCLUDES]->(r) AS stale, x.impact_statement
ORDER BY x.tier DESC LIMIT 30`],
  ["The skeptic's debate and human reviews", `MATCH (x:VexDecision)-[:FOR]->(:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
WHERE x.review IS NOT NULL
OPTIONAL MATCH (a:Argument)-[:ABOUT]->(x)
OPTIONAL MATCH (a)-[:CITES]->(f:SourceFile)
RETURN v.id, x.status, x.review, x.review_reason, a.role, a.sustained, a.claim, f.path + ':' + toString(a.line) AS cites
ORDER BY v.id LIMIT 40`],
  ["Triage funnel", `MATCH (p:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)
WITH DISTINCT p, v
OPTIONAL MATCH (x:VexDecision)-[:ASSESSES]->(v), (x)-[:FOR]->(p), (x)-[:FOR_VERSION]->(r:Release)
WHERE (p)-[:INCLUDES]->(r)
WITH v, collect(x) AS xs
RETURN CASE WHEN size(xs) = 0 THEN 'open' ELSE xs[0].status + ' (tier ' + xs[0].tier + ')' END AS outcome, count(*) AS advisories
ORDER BY advisories DESC`],
  ["Ledger: who settled what", `MATCH (p:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln)
WITH DISTINCT p, v
OPTIONAL MATCH (x:VexDecision)-[:ASSESSES]->(v), (x)-[:FOR]->(p)
WHERE NOT coalesce(x.review, '') IN ['rejected', 'refuted']
WITH v, x ORDER BY x.created_at DESC
WITH v, collect(x)[0] AS x
RETURN CASE WHEN x IS NULL THEN 'nobody yet'
            WHEN x.tier = '1' THEN 'rules'
            WHEN x.tier = '2' THEN 'rules (hint only)'
            WHEN x.tier = '3' AND x.review = 'approved' THEN 'agent, approved by a person'
            WHEN x.tier = '3' THEN 'agent, awaiting review'
            ELSE 'a person' END AS decided_by,
       coalesce(x.status, 'open') AS status, count(*) AS advisories
ORDER BY advisories DESC`],
  ["Ledger: AI 'safe' calls nobody signed off", `MATCH (x:VexDecision {status: 'not_affected', tier: '3'})-[:FOR]->(:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
WHERE coalesce(x.review, 'proposed') = 'proposed'
OPTIONAL MATCH (s:Argument {role: 'skeptic'})-[:ABOUT]->(x)
OPTIONAL MATCH (x)-[:INFORMED_BY]->(prior:VexDecision)
RETURN v.id, x.model, x.justification, count(DISTINCT s) AS skeptic_checks,
       count(DISTINCT prior) AS informed_by_prior_decisions
ORDER BY v.id LIMIT 25`],
  ["Ledger: what a person's verdicts taught the agent", `MATCH (x:VexDecision)-[:FOR]->(:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
MATCH (x)-[i:INFORMED_BY]->(y:VexDecision)-[:ASSESSES]->(w:Vuln)
WHERE y.review IN ['approved', 'rejected'] AND x.created_at > y.reviewed_at
RETURN v.id AS decided, x.status AS now, w.id AS after_reading, y.review AS person_said,
       y.review_reason AS because, round(i.score * 100) / 100 AS similarity
ORDER BY person_said DESC, similarity DESC LIMIT 25`],
  ["Same bug class, vector + graph", `MATCH (seed:Vuln)-[:AFFECTS]->(:Release)<-[:INCLUDES]-(:Project {id: $pid})
WITH DISTINCT seed ORDER BY seed.id LIMIT 1
MATCH (v:Vuln)
SEARCH v IN (VECTOR INDEX vuln_embedding FOR seed.embedding LIMIT 9) SCORE AS score
WITH seed, v, score WHERE v <> seed
OPTIONAL MATCH (v)-[:AFFECTS]->(r:Release)<-[:INCLUDES]-(p:Project)
RETURN seed.id AS like, v.id, v.summary, score, collect(DISTINCT p.id) AS projects ORDER BY score DESC`],
];
function renderExamples() {
  $("#examples").innerHTML = EXAMPLES.map(([n], i) => `<button data-i="${i}">${esc(n)}</button>`).join("");
  $("#examples").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { $("#query").value = EXAMPLES[b.dataset.i][1]; runCypher(); }));
}
// Minimal markdown for agent answers: escapes first, then bold, inline code and pipe tables.
function md(text) {
  const inline = (t) => esc(t).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
  const out = []; const lines = String(text || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*\|.*\|\s*$/.test(lines[i]) && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1] || "")) {
      const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      let html = `<table class="mdtable"><tr>${cells(lines[i]).map((c) => `<th>${inline(c)}</th>`).join("")}</tr>`;
      i += 2;
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) { html += `<tr>${cells(lines[i]).map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`; i++; }
      i--; out.push(html + "</table>");
    } else out.push(inline(lines[i].replace(/^#{1,4}\s+/, "")) + "\n");
  }
  return out.join("");
}

async function runCypher() {
  $("#result").innerHTML = `<div class="hint">Running…</div>`;
  try {
    const r = await api("/api/cypher", { method: "POST", body: { query: $("#query").value, params: { pid: state.project } } });
    const cols = r.rows.length ? Object.keys(r.rows[0]) : [];
    const cell = (v) => esc(typeof v === "object" && v !== null ? JSON.stringify(v) : v);
    $("#result").innerHTML = `<p class="hint">${r.count} row${r.count === 1 ? "" : "s"}${r.truncated ? " (first 200 shown)" : ""}${r.ms != null ? ` in ${r.ms.toFixed(1)} ms, live in Relate WASM` : ""}</p>
      <table><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>${r.rows.map((row) => `<tr>${cols.map((c) => `<td>${cell(row[c])}</td>`).join("")}</tr>`).join("")}</table>`;
  } catch (e) {
    $("#result").innerHTML = `<div class="msg bot err">${esc(e.message)}</div>`;
  }
}
function planLines(node, depth = 0, out = []) {
  if (!node) return out;
  const est = node.estimated_rows != null ? ` ~${node.estimated_rows} rows` : "";
  out.push(`${"  ".repeat(depth)}${depth ? "└ " : ""}${node.operator}${est}${node.details ? `  ${node.details}` : ""}`);
  (node.children || []).forEach((c) => planLines(c, depth + 1, out));
  return out;
}
async function explainCypher() {
  $("#result").innerHTML = `<div class="hint">Planning…</div>`;
  try {
    const r = await api("/api/cypher/plan", { method: "POST", body: { query: $("#query").value, params: { pid: state.project } } });
    const kind = { r: "read-only", w: "write", rw: "read-write", s: "schema" }[r.queryType] || r.queryType;
    $("#result").innerHTML = `<p class="hint">Relate's plan, without running it. Relate classifies this statement as <b>${esc(kind)}</b>${r.queryType === "r" ? "" : ", so Run will refuse it"}.</p><pre class="plan">${esc(planLines(r.plan && r.plan.root).join("\n"))}</pre>`;
  } catch (e) {
    $("#result").innerHTML = `<div class="msg bot err">${esc(e.message)}</div>`;
  }
}
$("#run").addEventListener("click", runCypher);
$("#explain").addEventListener("click", explainCypher);
$("#cancel-query")?.addEventListener("click", () => {
  if (live.waiting.size) restartLive("Cancelled. Relate is reloading the graph in a fresh worker (about 2 s).");
});
$("#query").addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") runCypher(); });

/* ---------- scan ---------- */
$("#open-scan").addEventListener("click", () => $("#scan-dialog").showModal());
$("#scan-go").addEventListener("click", async (e) => {
  e.preventDefault();
  const url = $("#scan-url").value.trim(), file = $("#scan-file").files[0], name = $("#scan-name").value.trim();
  const status = $("#scan-status");
  e.target.disabled = true;
  status.textContent = url ? "Cloning, resolving dependencies and fetching advisories… (large repos take a minute)" : "Reading lockfile and fetching advisories…";
  try {
    let r;
    if (url) r = await api("/api/scan/url", { method: "POST", body: { url, name: name || null } });
    else if (file) {
      if (!name) throw new Error("Give the project a name.");
      const fd = new FormData(); fd.append("file", file); fd.append("name", name);
      r = await api("/api/scan/upload", { method: "POST", body: fd });
    } else throw new Error("Enter a repository URL or choose a lockfile.");
    status.textContent = `Loaded ${r.releases} packages, ${r.vulns} advisories, ${r.source_files ?? 0} source files.`;
    $("#scan-dialog").close();
    const projects = await api("/api/projects");
    $("#project").innerHTML = projects.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.ecosystem)})</option>`).join("");
    await selectProject(r.project);
  } catch (err) {
    status.textContent = err.message;
  } finally {
    e.target.disabled = false;
  }
});

$("#project").addEventListener("change", (e) => selectProject(e.target.value));
boot().catch((e) => { $("#summary").innerHTML = `<div class="msg bot err">${esc(e.message)}</div>`; });
if (!STATIC) $("#cancel-query").hidden = true;
