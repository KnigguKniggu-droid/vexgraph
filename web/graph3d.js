// 3D view of the same risk graph app.js draws in 2D. It reads state.cy (the cytoscape graph),
// mirrors its highlighted chains, and lights up whatever a Cypher result names.
// The library (three.js + d3-force-3d, ~1.5 MB) is loaded only when 3D is first shown.
(() => {
  const $ = (s) => document.querySelector(s);
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const LIB = document.currentScript.src.replace(/graph3d\.js.*$/, "vendor/3d-force-graph.min.js");
  const C = { project: "#f4efe8", release: "#8b8f98", file: "#7fa8ff", used: "#ff4b2b", reachable: "#ffb648", cold: "#4e4a4c", hot: "#ff4b2b", edge: "rgba(160,150,150,0.16)", edgeHot: "#ff6a3d", dim: "#2a2526" };
  const view = { mode: "2d", fg: null, lib: null, data: null, lit: new Set(), litEdges: new Set(), source: null, sig: "", spin: true };

  const webgl = (() => { try { const c = document.createElement("canvas"); return !!(c.getContext("webgl2") || c.getContext("webgl")); } catch (e) { return false; } })();
  const host = document.createElement("div");
  host.id = "cy3d"; host.className = "cy3d hidden";
  host.setAttribute("aria-label", "3D view of the risk graph. Drag to orbit, scroll to zoom, click a node to open it.");
  $("#cy").after(host);
  const toast = document.createElement("div");
  toast.className = "lit-toast hidden"; toast.setAttribute("role", "status");
  host.after(toast);

  const btns = [...document.querySelectorAll(".view-toggle button")];
  if (!webgl) { btns.find((b) => b.dataset.view === "3d").disabled = true; btns.find((b) => b.dataset.view === "3d").title = "WebGL is not available in this browser"; }

  const loadLib = () => view.lib || (view.lib = new Promise((ok, fail) => {
    if (window.ForceGraph3D) return ok(window.ForceGraph3D);
    const s = document.createElement("script");
    s.src = LIB; s.onload = () => ok(window.ForceGraph3D); s.onerror = () => fail(new Error("3D library failed to load"));
    document.head.appendChild(s);
  }));

  const colorOf = (n) => n.kind === "vuln" ? (n.reach === "used" ? C.used : n.reach === "reachable" ? C.reachable : C.cold) : (C[n.kind] || C.release);
  const linkKey = (l) => `${l.source.id || l.source}>${l.target.id || l.target}`;

  function snapshot() {
    const cy = state.cy;
    if (!cy) return null;
    const nodes = cy.nodes().map((n) => ({ ...n.data() }));
    const links = cy.edges().map((e) => ({ source: e.data("source"), target: e.data("target"), type: e.data("type") }));
    return { nodes, links };
  }

  function nodeColor(n) {
    if (!view.lit.size) return colorOf(n);
    return view.lit.has(n.id) ? (n.kind === "project" ? C.project : n.kind === "vuln" ? colorOf(n) : C.hot) : C.dim;
  }
  function nodeSize(n) {
    const base = n.kind === "project" ? 22 : n.kind === "vuln" ? (n.reach === "used" ? 5 : n.reach === "reachable" ? 3.4 : 2) : n.kind === "file" ? 4 : 2;
    return view.lit.has(n.id) ? base * 3 : base;
  }
  const isHot = (l) => view.litEdges.has(linkKey(l));

  async function build() {
    const ForceGraph3D = await loadLib();
    const data = snapshot();
    if (!data) return;
    view.data = data;
    if (!view.fg) {
      view.fg = ForceGraph3D({ controlType: "orbit" })(host)
        .backgroundColor("rgba(0,0,0,0)")
        .showNavInfo(false)
        .nodeId("id")
        .nodeLabel((n) => `<div class="tip3d"><b>${escapeHtml(n.label || n.id)}</b><span>${escapeHtml(n.kind === "vuln" ? `advisory, ${n.reach || "not referenced"}` : n.kind === "release" ? "package" : n.kind)}</span></div>`)
        .nodeVal(nodeSize)
        .nodeRelSize(3.2)
        .nodeColor(nodeColor)
        .nodeOpacity(0.92)
        .nodeResolution(14)
        .linkColor((l) => isHot(l) ? C.edgeHot : C.edge)
        .linkWidth((l) => isHot(l) ? 1.6 : 0)
        .linkOpacity(0.5)
        .linkDirectionalParticles((l) => isHot(l) && !calm.matches ? 3 : 0)
        .linkDirectionalParticleWidth(2.2)
        .linkDirectionalParticleSpeed(0.012)
        .linkDirectionalParticleColor(() => "#ffd2b8")
        .cooldownTicks(calm.matches ? 60 : 160)
        .warmupTicks(calm.matches ? 80 : 20)
        .onNodeClick((n) => { stopSpin(); const el = state.cy && state.cy.getElementById(n.id); if (el && el.length) el.emit("tap"); focusOn([n]); })
        .onNodeHover((n) => { host.style.cursor = n ? "pointer" : "grab"; })
        .onBackgroundClick(() => { if (view.lit.size) { clearLit(); } })
        .onEngineStop(() => { if (view.fitPending) { view.fitPending = false; view.fg.zoomToFit(calm.matches ? 0 : 900, 30); } });
      view.fg.d3Force("charge").strength(-38);
      view.fg.d3Force("link").distance((l) => l.type === "AFFECTS" ? 14 : 22);
      host.addEventListener("pointerdown", () => { stopSpin(); tuck(); });
      host.addEventListener("wheel", stopSpin, { passive: true });
      startSpin();
    }
    view.fg.graphData(data);
    resize();
    view.fitPending = true;
    syncFromCy(true);
  }

  function escapeHtml(s) { return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

  // A slow orbit around the graph's centre until the visitor touches the scene.
  function startSpin() {
    const c = view.fg && view.fg.controls();
    if (c && "autoRotate" in c) { c.autoRotate = view.spin && !calm.matches; c.autoRotateSpeed = 0.55; }
  }
  function stopSpin() { view.spin = false; startSpin(); }

  function refresh() {
    if (!view.fg) return;
    view.fg.nodeColor(view.fg.nodeColor()).nodeVal(view.fg.nodeVal()).linkColor(view.fg.linkColor()).linkWidth(view.fg.linkWidth()).linkDirectionalParticles(view.fg.linkDirectionalParticles());
  }

  function setLit(ids, source) {
    view.lit = new Set(ids);
    view.litEdges = new Set();
    if (view.data) for (const l of view.data.links) {
      const s = l.source.id || l.source, t = l.target.id || l.target;
      if (view.lit.has(s) && view.lit.has(t)) view.litEdges.add(`${s}>${t}`);
    }
    view.source = source;
    refresh();
  }
  function clearLit() { setLit([], null); toast.classList.add("hidden"); if (state.cy) state.cy.elements().removeClass("faded hot"); }

  function focusOn(nodes) {
    if (!view.fg || !nodes.length) return;
    const ids = new Set(nodes.map((n) => n.id));
    view.fitPending = false;
    const go = () => view.fg.zoomToFit(calm.matches ? 0 : 1100, 70, (n) => ids.has(n.id));
    if (nodes.some((n) => n.x == null)) setTimeout(go, 600); else go();
  }

  // Mirror the 2D graph's highlighted chains (opening an advisory, a package, a file).
  function syncFromCy(force) {
    const cy = state.cy;
    if (!cy || view.source === "query") return;
    const hot = cy.nodes(".hot").map((n) => n.id());
    const sig = hot.join("|");
    if (!force && sig === view.sig) return;
    view.sig = sig;
    setLit(hot, hot.length ? "cy" : null);
    if (hot.length && view.mode === "3d" && view.data) focusOn(view.data.nodes.filter((n) => view.lit.has(n.id)));
  }
  setInterval(() => { if (view.mode === "3d") syncFromCy(false); }, 500);

  // A Cypher result lights up every node it names: ids, labels, or name@version.
  function fromResult() {
    const table = $("#result table");
    if (!table || !state.cy) return;
    const index = new Map(), byName = new Map();
    state.cy.nodes().forEach((n) => {
      const d = n.data(); index.set(d.id, d.id); if (d.label) index.set(d.label, d.id);
      if (d.kind === "release" && d.label) { const name = d.label.replace(/@[^@]*$/, ""); byName.set(name, [...(byName.get(name) || []), d.id]); }
    });
    const found = new Set();
    table.querySelectorAll("td").forEach((td) => {
      const text = td.textContent;
      const parts = text.match(/[\w@./:\-]+/g) || [];
      for (const p of parts) {
        const id = index.get(p) || index.get(`npm:${p}`) || index.get(`pypi:${p}`);
        if (id) found.add(id);
        else if (byName.has(p)) byName.get(p).forEach((x) => found.add(x));
      }
    });
    if (!found.size) { toastSay("This result names no node in the graph on screen."); return; }
    view.source = "query";
    // Also light the edges between consecutive named nodes, so paths show as paths.
    if (state.cy) {
      state.cy.elements().removeClass("hot").addClass("faded");
      found.forEach((id) => state.cy.getElementById(id).removeClass("faded").addClass("hot"));
      state.cy.edges().filter((e) => found.has(e.source().id()) && found.has(e.target().id())).removeClass("faded").addClass("hot");
    }
    const proj = state.cy.nodes("[kind='project']").map((n) => n.id());
    if (table.textContent.match(/OWASP|project/i)) proj.forEach((x) => found.add(x));
    setLit([...found], "query");
    tuck();
    toastSay(`${found.size} node${found.size === 1 ? "" : "s"} from your query lit up in the graph.`, true);
    if (view.mode === "3d" && view.data) focusOn(view.data.nodes.filter((n) => found.has(n.id)));
  }
  function toastSay(text, withClear) {
    toast.innerHTML = `<span>${escapeHtml(text)}</span>${withClear ? `<button type="button" class="linkish">clear</button>` : ""}`;
    toast.classList.remove("hidden");
    toast.querySelector("button")?.addEventListener("click", () => { view.source = null; clearLit(); });
  }
  new MutationObserver(() => {
    if ($("#result table")) fromResult();
  }).observe($("#result"), { childList: true });
  // Opening an advisory hands highlighting back to the 2D graph's chains.
  new MutationObserver(() => { if (view.source === "query") { view.source = null; toast.classList.add("hidden"); } view.sig = ""; }).observe($("#detail"), { childList: true });

  // Once the visitor starts exploring, the hero folds down to its shortcut row.
  function tuck() { $("#intro")?.classList.add("tucked"); }
  document.querySelectorAll(".go").forEach((b) => b.addEventListener("click", tuck));

  function resize() {
    if (!view.fg) return;
    view.fg.width(host.clientWidth).height(host.clientHeight);
  }
  new ResizeObserver(resize).observe(host);

  async function setMode(mode, save) {
    if (mode === "3d" && !webgl) mode = "2d";
    view.mode = mode;
    btns.forEach((b) => { const on = b.dataset.view === mode; b.classList.toggle("on", on); b.setAttribute("aria-pressed", on); });
    document.body.dataset.view = mode;
    host.classList.toggle("hidden", mode !== "3d");
    $("#cy").classList.toggle("off", mode === "3d");
    if (save) try { localStorage.setItem("vexgraph-view", mode); } catch (e) {}
    if (mode === "3d") {
      host.classList.add("loading");
      try { await build(); } catch (e) { toastSay("3D could not start here, so the 2D graph is shown."); return setMode("2d"); }
      host.classList.remove("loading");
      view.fg.resumeAnimation();
    } else {
      if (view.fg) view.fg.pauseAnimation();
      if (state.cy) { state.cy.resize(); }
    }
  }
  btns.forEach((b) => b.addEventListener("click", () => setMode(b.dataset.view, true)));
  $("#fit").addEventListener("click", () => { if (view.mode === "3d" && view.fg) view.fg.zoomToFit(calm.matches ? 0 : 700, 40); });

  // Rebuild when the project changes (app.js replaces state.cy).
  let lastCy = null;
  setInterval(() => {
    if (state.cy && state.cy !== lastCy) {
      lastCy = state.cy;
      view.sig = ""; view.source = null; view.lit = new Set(); toast.classList.add("hidden");
      if (view.mode === "3d") build();
    }
  }, 400);

  // For the spatial HUD (hud.js): orientation controls read and steer the 3D scene through this.
  window.vexGraph3d = {
    get fg() { return view.fg; }, get mode() { return view.mode; }, get lit() { return view.lit; },
    get spinning() { return !!(view.fg && view.fg.controls().autoRotate); },
    setSpin(on) { view.spin = on; startSpin(); },
    focusLit() { if (view.data && view.lit.size) { focusOn(view.data.nodes.filter((n) => view.lit.has(n.id))); return true; } return false; },
    clear: () => { view.source = null; clearLit(); },
  };

  let start = "2d";
  let chosen = null;
  try { chosen = localStorage.getItem("vexgraph-view"); } catch (e) {}
  start = chosen || (window.matchMedia("(min-width: 1201px)").matches ? "3d" : "2d");
  // 3D is the desktop default, but a laptop GPU that can't keep it smooth gets the 2D view instead
  // (only when 3D was our pick, not the visitor's): average the first ~60 frames after it starts.
  function checkSmooth() {
    let n = 0; const t0 = performance.now();
    const tick = () => {
      if (view.mode !== "3d") return;
      if (++n < 60 && performance.now() - t0 < 4000) return requestAnimationFrame(tick);
      const fps = Math.round((1000 * n) / (performance.now() - t0));
      if (fps < 30) { setMode("2d"); toastSay(`3D ran at ${fps} fps on this device, so the 2D graph is shown. Press 3D to switch back.`); }
    };
    requestAnimationFrame(tick);
  }
  const begin = () => (state.cy ? setMode(start).then(() => { if (start === "3d" && !chosen) checkSmooth(); }) : setTimeout(begin, 200));
  begin();
})();
