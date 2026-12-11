// Spatial HUD: on desktop the graph fills the whole window and the summary and side panel float over it
// as collapsible heads-up panels. A 3D graph is easy to get lost in (occlusion, depth, no sense of up),
// so this adds orientation aids: a home view, focus on what's lit, an orbit switch, zoom, an axis gizmo
// that shows which way is up, depth fog, a status line saying what is on screen, and it keeps the
// graph centred in the part of the window the panels leave free. Keys: [ and ] fold the panels,
// H home, F focus, O orbit. Panels scroll with Lenis unless the visitor prefers reduced motion.
(() => {
  const $ = (s) => document.querySelector(s);
  const wide = window.matchMedia("(min-width: 1201px)");
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const body = document.body, summary = $(".summary"), panel = $(".panel"), stage = $(".canvas");
  if (!summary || !panel || !stage) return;
  const g3 = () => window.vexGraph3d;
  const store = (k, v) => { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) {} return null; };

  // ---- collapsible panels ----
  const foldL = document.createElement("button");
  foldL.type = "button"; foldL.className = "hud-fold hud-fold-l"; foldL.title = "Fold the summary away ( [ )";
  foldL.setAttribute("aria-label", "Fold the summary panel"); foldL.setAttribute("aria-controls", "summary");
  summary.prepend(foldL);
  const peek = document.createElement("button");
  peek.type = "button"; peek.className = "hud-peek"; peek.title = "Show the summary ( [ )";
  peek.innerHTML = '<b>–</b><span>need you</span>';
  body.append(peek);
  const foldR = document.createElement("button");
  foldR.type = "button"; foldR.className = "hud-fold hud-fold-r"; foldR.title = "Fold the side panel ( ] )";
  foldR.setAttribute("aria-label", "Fold the side panel");
  $(".tabs").append(foldR);

  function setFold(side, min, save) {
    const el = side === "l" ? summary : panel;
    el.classList.toggle("hud-min", min);
    (side === "l" ? foldL : foldR).setAttribute("aria-expanded", String(!min));
    if (side === "l") peek.classList.toggle("on", min);
    if (save) store(`vexgraph-hud-${side}`, min ? "1" : "0");
    layout();
  }
  foldL.addEventListener("click", () => setFold("l", true, true));
  peek.addEventListener("click", () => setFold("l", false, true));
  foldR.addEventListener("click", () => setFold("r", !panel.classList.contains("hud-min"), true));
  // a folded side panel is a rail of tab icons: picking one opens the panel on that tab
  $(".tabs").addEventListener("click", (e) => { if (e.target.closest("[data-tab]") && panel.classList.contains("hud-min")) setFold("r", false, true); });
  // the headline number rides along on the summary's peek tab
  const syncPeek = () => { const h = $(".summary .headline"); if (h) peek.querySelector("b").textContent = h.textContent.trim(); };
  new MutationObserver(syncPeek).observe(summary, { childList: true, subtree: true, characterData: true });

  // ---- orientation cluster ----
  const nav = document.createElement("div");
  nav.className = "orient"; nav.setAttribute("role", "toolbar"); nav.setAttribute("aria-label", "Graph orientation");
  nav.innerHTML = `
    <div class="orient-status" aria-live="polite"></div>
    <svg class="gizmo" viewBox="-34 -34 68 68" role="img" aria-label="Axis gizmo: which way the camera faces. Click to return home."><circle r="31" /></svg>
    <div class="orient-btns">
      <button type="button" data-act="home" title="Home view (H)" aria-label="Home view"><i class="o-home"></i></button>
      <button type="button" data-act="focus" title="Frame what is lit (F)" aria-label="Frame the lit nodes"><i class="o-focus"></i></button>
      <button type="button" data-act="spin" title="Orbit on or off (O)" aria-label="Orbit" aria-pressed="false"><i class="o-spin"></i></button>
      <button type="button" data-act="in" title="Zoom in" aria-label="Zoom in"><i class="o-in"></i></button>
      <button type="button" data-act="out" title="Zoom out" aria-label="Zoom out"><i class="o-out"></i></button>
    </div>`;
  stage.append(nav);
  const status = nav.querySelector(".orient-status"), gizmo = nav.querySelector(".gizmo");
  $(".canvas-head h2")?.after(status); // the status line reads as the graph bar's subtitle
  const ns = "http://www.w3.org/2000/svg";
  const AX = [["x", [1, 0, 0], "#d4163a"], ["y", [0, 1, 0], "#221010"], ["z", [0, 0, 1], "#7b6363"]];
  const axEls = AX.map(([name, , col]) => {
    const g = document.createElementNS(ns, "g");
    g.innerHTML = `<line x1="0" y1="0" stroke="${col}" stroke-width="2.2" stroke-linecap="round"/><circle r="6.5" fill="${col}"/><text text-anchor="middle" dy="3.3">${name.toUpperCase()}</text>`;
    gizmo.append(g); return g;
  });

  const cam = () => g3()?.fg?.camera();
  const ctr = () => g3()?.fg?.controls();
  function home() {
    const api = g3(); if (!api || !api.fg) return;
    const fg = api.fg, b = fg.getGraphBbox();
    if (!b) return;
    const c = { x: (b.x[0] + b.x[1]) / 2, y: (b.y[0] + b.y[1]) / 2, z: (b.z[0] + b.z[1]) / 2 };
    const span = Math.max(b.x[1] - b.x[0], b.y[1] - b.y[0], b.z[1] - b.z[0]);
    const d = (span / 2) / Math.tan((cam().fov * Math.PI) / 360) * 1.15;
    cam().up.set(0, 1, 0);
    fg.cameraPosition({ x: c.x, y: c.y + d * 0.18, z: c.z + d }, c, calm.matches ? 0 : 900);
  }
  function zoom(f) {
    const c = cam(), t = ctr()?.target; if (!c || !t) return;
    const p = { x: t.x + (c.position.x - t.x) * f, y: t.y + (c.position.y - t.y) * f, z: t.z + (c.position.z - t.z) * f };
    g3().fg.cameraPosition(p, t, calm.matches ? 0 : 400);
  }
  function act(a) {
    const api = g3();
    if (a === "home") { if (api?.mode === "3d") home(); else $("#fit")?.click(); }
    if (a === "focus") { if (!(api && api.focusLit())) say("Nothing is lit yet: open an advisory or run a query."); }
    if (a === "spin" && api) api.setSpin(!api.spinning);
    if (a === "in") zoom(0.7);
    if (a === "out") zoom(1.45);
  }
  nav.addEventListener("click", (e) => { const b = e.target.closest("[data-act]"); if (b) act(b.dataset.act); });
  gizmo.addEventListener("click", () => act("home"));
  let note = "", noteUntil = 0;
  const say = (t) => { note = t; noteUntil = performance.now() + 3500; };

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest("input, textarea, select, [contenteditable]")) return;
    const k = e.key.toLowerCase();
    if (k === "[" && body.classList.contains("spatial")) setFold("l", !summary.classList.contains("hud-min"), true);
    else if (k === "]" && body.classList.contains("spatial")) setFold("r", !panel.classList.contains("hud-min"), true);
    else if (k === "h") act("home");
    else if (k === "f") act("focus");
    else if (k === "o") act("spin");
    else return;
    e.preventDefault();
  });

  // ---- depth fog: far nodes fade into the light ground, so depth reads without moving the camera ----
  let fogged = null;
  function fog() {
    const fg = g3()?.fg; if (!fg) return;
    const scene = fg.scene();
    if (fogged !== scene) {
      let Color = null;
      scene.traverse((o) => { if (!Color && o.material && o.material.color) Color = o.material.color.constructor; });
      if (!Color) return;
      scene.fog = { isFog: true, name: "", color: new Color(0xf3f4f6), near: 100, far: 1000, clone() { return this; }, toJSON() { return {}; } };
      scene.traverse((o) => { if (o.material) [].concat(o.material).forEach((m) => { m.needsUpdate = true; }); });
      fogged = scene;
    }
    const c = cam(), t = ctr()?.target;
    if (c && t) {
      const d = Math.hypot(c.position.x - t.x, c.position.y - t.y, c.position.z - t.z);
      scene.fog.near = d * 0.9; scene.fog.far = d * 2.6;
    }
  }

  // ---- layout: insets for the free part of the window, and the 3D camera centred in it ----
  let insets = "", hudL = 0, hudR = 0, hudT = 0;
  function layout() {
    const on = wide.matches;
    body.classList.toggle("spatial", on);
    if (!on) { hudL = hudR = hudT = 0; body.style.removeProperty("--hud-l"); body.style.removeProperty("--hud-r"); return; }
    const l = summary.classList.contains("hud-min") ? 14 : 14 + summary.offsetWidth + 14;
    const r = 14 + panel.offsetWidth + 14;
    body.style.setProperty("--hud-l", `${Math.round(l)}px`);
    body.style.setProperty("--hud-r", `${Math.round(r)}px`);
    hudL = Math.round(l); hudR = Math.round(r); hudT = Math.round($(".top").getBoundingClientRect().bottom);
  }
  function centre() {
    const c = cam(); if (!c || !c.setViewOffset) return;
    const W = stage.clientWidth, H = stage.clientHeight;
    const l = hudL, r = hudR, top = hudT;
    const key = `${W}|${H}|${l}|${r}|${top}`;
    if (key === insets) return;
    insets = key;
    if (l || r || top) c.setViewOffset(W, H, (r - l) / 2, -top / 2, W, H); else c.clearViewOffset();
    c.updateProjectionMatrix();
  }

  // one loop: gizmo, status, fog, centring; idles when the 3D view is off or the tab is hidden
  const v = [0, 0, 0];
  function frame() {
    const api = g3(), is3d = api?.mode === "3d" && api.fg;
    nav.classList.toggle("flat", !is3d);
    if (is3d && !document.hidden) {
      const c = cam();
      centre(); fog();
      c.updateMatrixWorld();
      const e = c.matrixWorldInverse.elements;
      const pts = AX.map(([, a], i) => {
        v[0] = e[0] * a[0] + e[4] * a[1] + e[8] * a[2];
        v[1] = e[1] * a[0] + e[5] * a[1] + e[9] * a[2];
        v[2] = e[2] * a[0] + e[6] * a[1] + e[10] * a[2];
        return { i, x: v[0] * 22, y: -v[1] * 22, z: v[2] };
      }).sort((a, b) => a.z - b.z);
      pts.forEach((p) => {
        const g = axEls[p.i];
        g.querySelector("line").setAttribute("x2", p.x.toFixed(1)); g.querySelector("line").setAttribute("y2", p.y.toFixed(1));
        g.querySelector("circle").setAttribute("cx", p.x.toFixed(1)); g.querySelector("circle").setAttribute("cy", p.y.toFixed(1));
        g.querySelector("text").setAttribute("x", p.x.toFixed(1)); g.querySelector("text").setAttribute("y", p.y.toFixed(1));
        g.style.opacity = p.z > 0 ? 0.45 : 1;
        gizmo.append(g);
      });
      nav.querySelector('[data-act="spin"]').setAttribute("aria-pressed", String(api.spinning));
    }
    const n = api?.fg ? api.fg.graphData().nodes.length : (typeof state !== "undefined" && state.cy ? state.cy.nodes().length : 0);
    const lit = api?.lit?.size || 0;
    const text = performance.now() < noteUntil ? note : lit ? `Focused: ${lit} lit of ${n.toLocaleString()} nodes` : `Whole graph: ${n.toLocaleString()} nodes`;
    if (status.textContent !== text) status.textContent = text;
    requestAnimationFrame(frame);
  }

  wide.addEventListener?.("change", () => { layout(); insets = ""; });
  window.addEventListener("resize", () => { layout(); });
  setFold("l", store("vexgraph-hud-l") === "1", false);
  setFold("r", store("vexgraph-hud-r") === "1", false);
  new ResizeObserver(() => { layout(); }).observe(panel);
  syncPeek();
  requestAnimationFrame(frame);

  // ---- smooth scrolling inside the panels (Lenis, self-hosted), never on the graph itself ----
  if (calm.matches || !window.Lenis || !wide.matches) return; // narrow layouts scroll the page itself
  const smooth = (el) => { if (!el) return; el.setAttribute("data-lenis", ""); new window.Lenis({ wrapper: el, content: el, eventsTarget: el, naiveDimensions: true, autoRaf: true, lerp: 0.12, wheelMultiplier: 0.9 }); };
  [summary, $("#tab-vulns"), $("#tab-detail"), $("#tab-cypher"), $("#chat")].forEach(smooth);
  $("#query")?.setAttribute("data-lenis-prevent", "");
})();
