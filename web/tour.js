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

  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const EASE = "cubic-bezier(.22,1,.36,1)";

  // Headline number counts up each time the summary is drawn (a project switch redraws it).
  const rollCounter = () => {
    const h = $("#summary .headline");
    if (!h || h.dataset.rolled) return;
    h.dataset.rolled = "1";
    const end = parseInt(h.textContent.replace(/[^\d]/g, ""), 10);
    if (!Number.isFinite(end) || end < 2 || calm.matches) return;
    const t0 = performance.now(), dur = 900;
    const frame = (t) => {
      const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 4);
      h.textContent = Math.round(end * e).toLocaleString();
      if (k < 1) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  };
  new MutationObserver(rollCounter).observe($("#summary"), { childList: true });
  rollCounter();

  // Opening an advisory: its title travels from the list row to the detail heading.
  let from = null;
  $("#vuln-list").addEventListener("click", (e) => {
    const t = e.target.closest(".row")?.querySelector(".title");
    from = t ? { rect: t.getBoundingClientRect(), at: performance.now() } : null;
  }, true);
  new MutationObserver(() => {
    const h = $("#detail h3");
    if (!h || !from || performance.now() - from.at > 4000 || calm.matches) return;
    const a = from.rect; from = null;
    const b = h.getBoundingClientRect();
    if (!b.width || !a.width) return;
    h.animate([
      { transform: `translate(${a.left - b.left}px, ${a.top - b.top}px) scale(${Math.min(1.4, a.height / b.height)})`, transformOrigin: "0 0", opacity: .4 },
      { transform: "none", transformOrigin: "0 0", opacity: 1 },
    ], { duration: 520, easing: EASE });
  }).observe($("#detail"), { childList: true });

  // Tabs work from the keyboard like a tablist: arrows move, Home and End jump.
  const tabs = [...document.querySelectorAll(".tabs button")];
  tabs.forEach((b) => { b.setAttribute("role", "tab"); });
  const markTabs = () => tabs.forEach((b) => {
    const on = b.classList.contains("on");
    b.setAttribute("aria-selected", on); b.tabIndex = on ? 0 : -1;
  });
  new MutationObserver(markTabs).observe($(".tabs"), { subtree: true, attributes: true, attributeFilter: ["class"] });
  markTabs();
  $(".tabs").addEventListener("keydown", (e) => {
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    const j = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (j == null) return;
    e.preventDefault();
    const next = tabs[(j + tabs.length) % tabs.length];
    next.click(); next.focus();
  });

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
