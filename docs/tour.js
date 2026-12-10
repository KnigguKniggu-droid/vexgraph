// First-visit guide: the intro strip's three shortcuts, and the header pill that says whether
// Relate is running in this tab. Kept apart from app.js; it only clicks what app.js already wires up.
(() => {
  const $ = (s) => document.querySelector(s);
  const STATIC = !!window.VEXGRAPH_STATIC;
  const intro = $("#intro");

  if (!STATIC) {
    $("#intro-where").textContent = "This page queries the Relate store in data/graph through the local server.";
    $('.go[data-go="cypher"] small').textContent = "read-only Cypher";
  }
  try { if (sessionStorage.getItem("vexgraph-intro") === "hidden") intro.classList.add("hidden"); } catch (e) {}
  $("#intro-x").addEventListener("click", () => {
    intro.classList.add("hidden");
    try { sessionStorage.setItem("vexgraph-intro", "hidden"); } catch (e) {}
  });

  const tab = (name) => $(`.tabs button[data-tab="${name}"]`).click();
  const flash = (el) => {
    el.scrollIntoView({ behavior: "smooth", block: "center" });
    el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
  };
  const panelOnScreen = () => {
    if (window.matchMedia("(max-width: 1200px)").matches) $(".panel").scrollIntoView({ behavior: "smooth" });
  };

  const go = {
    cypher() {
      tab("cypher"); panelOnScreen();
      const first = $("#examples button");
      if (first) flash(first.parentElement);
      $("#query").focus({ preventScroll: true });
    },
    simulate() {
      const ready = () => $("#sim-ver");
      if (!ready()) {
        const row = $("#vuln-list .row");
        if (row) row.click();
      }
      tab("detail"); panelOnScreen();
      let tries = 0;
      const wait = setInterval(() => {
        const el = ready();
        if (el || ++tries > 40) {
          clearInterval(wait);
          if (el) { flash(el.parentElement); el.focus({ preventScroll: true }); }
        }
      }, 100);
    },
    agent() {
      tab("agent"); panelOnScreen();
      const btn = $("#auto-triage");
      if (btn) flash(btn.parentElement);
    },
  };
  document.querySelectorAll(".go").forEach((b) => b.addEventListener("click", () => go[b.dataset.go]()));

  // Header pill mirrors app.js's live state (the #live-badge text in the Cypher tab).
  const pill = $("#live-pill");
  if (!STATIC) {
    pill.dataset.state = "ready";
    pill.querySelector("span").textContent = "Relate store, local server";
    return;
  }
  const sync = () => {
    const badge = $("#live-badge");
    if (!badge) return;
    const t = badge.textContent;
    const state = badge.classList.contains("failed") ? "failed" : /^Live Relate/.test(t) ? "ready" : "loading";
    const m = t.match(/([\d,]+) nodes, ([\d,]+) relationships/);
    pill.dataset.state = state;
    document.body.dataset.live = state;
    pill.querySelector("span").textContent =
      state === "ready" ? `Relate WASM live${m ? ` · ${m[1]} nodes` : ""}`
      : state === "failed" ? "Relate WASM unavailable, snapshot mode"
      : "Relate WASM loading";
    pill.title = t;
  };
  new MutationObserver(sync).observe($("#tab-cypher"), { childList: true, subtree: true, characterData: true });
  sync();
  pill.addEventListener("click", () => go.cypher());
})();
