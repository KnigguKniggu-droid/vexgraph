// 3D view of the same risk graph app.js draws in 2D. It reads state.cy (the cytoscape graph),
// mirrors its highlighted chains, and lights up whatever a Cypher result names.
// The library (three.js + d3-force-3d, ~1.5 MB) is loaded only when 3D is first shown.
(() => {
  const $ = (s) => document.querySelector(s);
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const LIB = document.currentScript.src.replace(/graph3d\.js.*$/, "vendor/3d-force-graph.min.js");
  // light stage: ink and crimson on a grey ground; a lit chain turns acid lime (crimson stays on used advisories)
  const C = { project: "#221010", release: "#7b6363", file: "#221010", used: "#d4163a", reachable: "#d9627a", cold: "#b9b1b2", hot: "#c6e400", edge: "rgba(34,16,16,0.22)", edgeHot: "#221010", dim: "#dcdadb", litCold: "#a59b9c", hover: "#221010" };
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
    if (n.id === view.hover) return C.hover;
    if (!view.lit.size) return colorOf(n);
    // A lit advisory nobody's code references would keep its grey and vanish among the dimmed
    // nodes, so lit cold advisories turn pale instead.
    if (!view.lit.has(n.id)) return C.dim;
    if (n.kind === "project") return C.project;
    if (n.kind === "file") return C.file;
    if (n.kind === "vuln") return colorOf(n) === C.cold ? C.litCold : colorOf(n);
    return C.hot;
  }
  function nodeSize(n) {
    const base = n.kind === "project" ? 22 : n.kind === "vuln" ? (n.reach === "used" ? 5 : n.reach === "reachable" ? 3.4 : 2) : n.kind === "file" ? 4 : 2;
    return n.id === view.hover ? Math.max(base * 4, 14) : view.lit.has(n.id) ? base * 3 : base;
  }
  const isHot = (l) => view.litEdges.has(linkKey(l));
  // the legend chips hide kinds of node in 2D; 3D follows the same display state
  const shown = (n) => { const id = n.id || n; const el = state.cy && state.cy.getElementById(id); return !el || !el.length || el.style("display") !== "none"; };
  addEventListener("vex:filter", () => { if (view.fg) { view.fg.nodeVisibility(view.fg.nodeVisibility()).linkVisibility(view.fg.linkVisibility()); setTags(); } });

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
        .nodeVisibility(shown)
        .linkVisibility((l) => shown(l.source) && shown(l.target))
        .nodeOpacity(0.92)
        .nodeResolution(14)
        .linkColor((l) => isHot(l) ? C.edgeHot : C.edge)
        .linkWidth((l) => isHot(l) ? 1.6 : 0)
        .linkOpacity(0.5)
        .linkDirectionalParticles((l) => isHot(l) && !calm.matches ? 3 : 0)
        .linkDirectionalParticleWidth(2.2)
        .linkDirectionalParticleSpeed(0.012)
        .linkDirectionalParticleColor(() => "#d4163a")
        .cooldownTicks(calm.matches ? 60 : 160)
        .warmupTicks(calm.matches ? 80 : 20)
        .onNodeClick((n) => { stopSpin(); const el = state.cy && state.cy.getElementById(n.id); if (el && el.length) el.emit("tap"); focusOn([n]); })
        .onNodeHover((n) => { host.style.cursor = n ? "pointer" : "grab"; dispatchEvent(new CustomEvent("vex:hover", { detail: n ? n.id : null })); })
        .onBackgroundClick(() => { if (view.lit.size) { clearLit(); } })
        .onEngineStop(() => { if (view.fitPending) { view.fitPending = false; view.fg.zoomToFit(calm.matches ? 0 : 900, fitPad(30)); } });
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

  function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }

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
    setTags();
  }
  function clearLit() { setLit([], null); toast.classList.add("hidden"); if (state.cy) state.cy.elements().removeClass("faded hot"); }

  function focusOn(nodes) {
    if (!view.fg || !nodes.length) return;
    const ids = new Set(nodes.map((n) => n.id));
    view.fitPending = false;
    const go = () => view.fg.zoomToFit(calm.matches ? 0 : 1100, fitPad(70), (n) => ids.has(n.id));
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
      // ui.js turns list cells into pills (<b>a</b><i></i><b>b</b>): read each pill on its own,
      // or the names run together and nothing on a chain matches.
      const pills = td.querySelectorAll(".path-cell b");
      const parts = pills.length ? [...pills].map((b) => b.textContent.trim()) : (td.textContent.match(/[\w@./:\-]+/g) || []);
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
    centerStage();
  }
  // The canvas runs under the side panels, so the camera's centre would sit behind the left one.
  // Shift the projection so the graph's centre is the middle of the stage you can see; picking and
  // the labels use the same camera, so they follow.
  function centerStage() {
    if (!view.fg) return;
    const W = host.clientWidth, H = host.clientHeight;
    if (!W || !H) return;
    const B = freeBox();
    const dx = Math.round((B.l + B.r) / 2 - W / 2), dy = Math.round((B.t + B.b) / 2 - H / 2);
    const key = `${W}x${H}:${dx},${dy}`;
    if (key === view.stageKey) return;
    view.stageKey = key;
    const cam = view.fg.camera();
    if (!dx && !dy) cam.clearViewOffset(); else cam.setViewOffset(W, H, -dx, -dy, W, H);
  }
  // zoomToFit pads the whole canvas: widen the padding so the fit lands inside the free box
  function fitPad(base) {
    const W = host.clientWidth, H = host.clientHeight, B = freeBox();
    // the library fits the box's largest side into the canvas height minus twice the padding
    return Math.min(base + Math.max(0, (H - Math.min(B.r - B.l, B.b - B.t)) / 2), H * 0.4);
  }
  setInterval(() => { if (view.mode === "3d" && !document.hidden) centerStage(); }, 300);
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
      setTags();
    } else {
      if (view.fg) view.fg.pauseAnimation();
      if (state.cy) { state.cy.resize(); }
    }
  }
  btns.forEach((b) => b.addEventListener("click", () => setMode(b.dataset.view, true)));
  $("#fit").addEventListener("click", () => { if (view.mode === "3d" && view.fg) view.fg.zoomToFit(calm.matches ? 0 : 700, fitPad(40)); });

  // Rebuild when the project changes (app.js replaces state.cy).
  let lastCy = null;
  setInterval(() => {
    if (state.cy && state.cy !== lastCy) {
      lastCy = state.cy;
      view.sig = ""; view.source = null; view.lit = new Set(); toast.classList.add("hidden");
      if (view.mode === "3d") build();
    }
  }, 400);

  // Labels ride the lit nodes, so a chain reads as names in the scene and not only as colour.
  // Plain HTML over the canvas: at most 18, placed each frame from graph2ScreenCoords, the
  // project and your files first, and a label that would sit on top of another is skipped.
  const tags = document.createElement("div");
  tags.className = "tags3d off"; tags.setAttribute("aria-hidden", "true");
  host.append(tags);
  const RANK = { project: 0, file: 1, vuln: 2, release: 3 };
  let tagNodes = [], tagEls = [], tagRaf = 0, tagBox = null, tagTick = 0;
  // The free part of the stage: between the floating panels (hud.js sets --hud-l / --hud-r),
  // below the graph header and above the hero shortcuts.
  function freeBox() {
    const r = host.getBoundingClientRect(), cs = getComputedStyle(document.body);
    const edge = (sel, side) => { const el = $(sel); if (!el || !el.offsetParent) return null; const b = el.getBoundingClientRect(); return b[side] - r.top; };
    return {
      l: parseFloat(cs.getPropertyValue("--hud-l")) || 0,
      r: r.width - (parseFloat(cs.getPropertyValue("--hud-r")) || 0) - 56,  // the orientation buttons
      t: Math.max(0, edge(".canvas-head", "bottom") ?? 0),
      b: Math.min(r.height, edge(".first-look", "top") ?? edge(".intro .intro-go", "top") ?? r.height),
    };
  }
  const tagText = (n) => n.kind === "vuln" ? n.id : n.kind === "file" ? String(n.label || n.id).replace(/^file:/, "") : (n.label || n.id);
  function setTags() {
    if (tags.parentNode !== host) host.append(tags);  // the 3D library empties its container on start
    tags.textContent = ""; tagBox = null;
    // packages on the three shortest chains the detail panel lists first get their names before the rest
    const near = new Set(view.source !== "query" && Array.isArray(state.lit?.[0]) ? state.lit[0].slice(0, 3).flat() : []);
    const rank = (n) => (RANK[n.kind] ?? 4) + (n.kind === "release" && !near.has(n.id) ? 2 : 0);
    tagNodes = (view.data?.nodes || []).filter((n) => view.lit.has(n.id) && n.id !== view.hover && shown(n))
      .sort((a, b) => rank(a) - rank(b)).slice(0, 18);
    const hov = view.hover && (view.data?.nodes || []).find((n) => n.id === view.hover);
    if (hov) tagNodes.unshift(hov);  // the node of the hovered list row is named first
    tagEls = tagNodes.map((n) => {
      const el = document.createElement("span");
      el.className = `tag3d k-${n.kind}${n.kind === "vuln" ? ` r-${n.reach || "unreferenced"}` : ""}${n === hov ? " hov" : ""}`;
      el.textContent = tagText(n);
      tags.append(el);
      return el;
    });
    if (!tagRaf) tagRaf = requestAnimationFrame(placeTags);
  }
  function placeTags() {
    tagRaf = 0;
    if (!view.fg || view.mode !== "3d" || !tagNodes.length || document.hidden) { tags.classList.add("off"); return; }
    tags.classList.remove("off");
    if (!tagBox || ++tagTick % 30 === 0) tagBox = freeBox();
    const B = tagBox, placed = [];
    tagNodes.forEach((n, i) => {
      const el = tagEls[i];
      const p = n.x == null ? null : view.fg.graph2ScreenCoords(n.x, n.y, n.z);
      const w = el.offsetWidth || 80;
      const hit = !p || p.x < B.l || p.y < B.t || p.x + w > B.r || p.y > B.b - 26 ||
        placed.some((q) => Math.abs(q.y - p.y) < 18 && p.x < q.x + q.w + 6 && q.x < p.x + w + 6);
      el.style.opacity = hit ? "0" : "";
      if (!hit) { placed.push({ x: p.x, y: p.y, w }); el.style.transform = `translate(${Math.round(p.x)}px, ${Math.round(p.y)}px)`; }
    });
    tagRaf = requestAnimationFrame(placeTags);
  }

  // For the spatial HUD (hud.js): orientation controls read and steer the 3D scene through this.
  window.vexGraph3d = {
    get fg() { return view.fg; }, get mode() { return view.mode; }, get lit() { return view.lit; },
    get spinning() { return !!(view.fg && view.fg.controls().autoRotate); },
    setSpin(on) { view.spin = on; startSpin(); },
    focusLit() { if (view.data && view.lit.size) { focusOn(view.data.nodes.filter((n) => view.lit.has(n.id))); return true; } return false; },
    clear: () => { view.source = null; clearLit(); },
    // A row hovered in the list lights its node here (null to let go).
    hover(id) {
      if (view.hover === id) return;
      view.hover = id;
      if (view.fg && view.mode === "3d") { view.fg.nodeColor(nodeColor).nodeVal(nodeSize); setTags(); }
    },
    // Light a chain one hop at a time (the first-visit trace), then hand back the full lit set.
    // Resolves false when 3D isn't showing, so the caller can fall back.
    trace(ids, step = 420) {
      if (view.mode !== "3d" || !view.data) return Promise.resolve(false);
      const have = new Set(view.data.nodes.map((n) => n.id));
      const seq = ids.filter((id) => have.has(id));
      const after = [...view.lit], src = view.source;
      if (!seq.length) return Promise.resolve(false);
      return new Promise((done) => {
        let i = 0;
        const tick = () => {
          if (view.lit.size && !seq.slice(0, i).every((id) => view.lit.has(id))) return done(false);  // something else took over
          setLit(seq.slice(0, ++i), src);
          if (i < seq.length) setTimeout(tick, calm.matches ? 0 : step);
          else setTimeout(() => { setLit(after.length ? after : seq, src); done(true); }, calm.matches ? 0 : step * 2);
        };
        tick();
      });
    },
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
