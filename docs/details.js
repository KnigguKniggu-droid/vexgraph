// Small interaction details: the tab marker slides between tabs, dialogs grow out of the button
// that opened them, an advisory id resolves into place when its detail opens, a list row and its
// graph node light together, and "?" opens a sheet of keyboard shortcuts.
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const calm = matchMedia("(prefers-reduced-motion: reduce)");

  // ---- tab marker: one pill that slides to the selected tab ----
  const tabs = $(".tabs");
  if (tabs) {
    const ink = document.createElement("i");
    ink.className = "tab-ink";
    ink.setAttribute("aria-hidden", "true");
    tabs.prepend(ink);
    tabs.classList.add("has-ink");
    const place = (instant) => {
      const on = $(".tabs button.on");
      if (!on || !on.offsetWidth) { ink.style.opacity = "0"; return; }
      if (instant) ink.style.transition = "none";
      Object.assign(ink.style, { opacity: "1", left: `${on.offsetLeft}px`, top: `${on.offsetTop}px`, width: `${on.offsetWidth}px`, height: `${on.offsetHeight}px` });
      if (instant) { ink.getBoundingClientRect(); ink.style.transition = ""; }
    };
    new MutationObserver(() => place(false)).observe(tabs, { subtree: true, attributes: true, attributeFilter: ["class"] });
    new ResizeObserver(() => place(true)).observe(tabs);
    place(true);
  }

  // ---- dialogs grow out of the control that opened them ----
  let opener = null;
  document.addEventListener("pointerdown", (e) => { opener = e.target.closest("button, a, [role=button]"); }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") opener = document.activeElement; }, true);
  const grow = (dlg) => {
    const r = opener && opener.isConnected ? opener.getBoundingClientRect() : null;
    const dx = r ? r.left + r.width / 2 - innerWidth / 2 : 0, dy = r ? r.top + r.height / 2 - innerHeight / 2 : 16;
    dlg.style.setProperty("--from", `translate(${Math.round(dx)}px, ${Math.round(dy)}px) scale(.35)`);
  };
  const watchDialog = (dlg) => new MutationObserver(() => { if (dlg.open) grow(dlg); }).observe(dlg, { attributes: true, attributeFilter: ["open"] });
  document.querySelectorAll("dialog").forEach(watchDialog);

  // ---- an advisory id resolves left to right when its detail opens ----
  const detail = $("#detail");
  if (detail) {
    const POOL = { a: "ABCDEFGHJKLMNPQRSTUVWXYZ", l: "abcdefghjkmnpqrstuvwxyz", d: "0123456789" };
    const kind = (c) => (/[A-Z]/.test(c) ? "a" : /[a-z]/.test(c) ? "l" : /\d/.test(c) ? "d" : "");
    let run = 0;
    new MutationObserver(() => {
      const p = $(":scope > p.mono", detail), node = p && p.firstChild;
      if (!node || node.nodeType !== 3 || calm.matches) return;
      const m = node.data.match(/^(GHSA|CVE|PYSEC)-\S+/);
      if (!m) return;
      const id = m[0], rest = node.data.slice(id.length), me = ++run, t0 = performance.now(), dur = 560;
      p.setAttribute("aria-busy", "true");
      const frame = (t) => {
        if (me !== run || !node.isConnected) return;
        const k = Math.min(1, (t - t0) / dur), fixed = Math.floor(k * k * (3 - 2 * k) * id.length);
        node.data = [...id].map((c, i) => {
          const pool = POOL[kind(c)];
          return i < fixed || !pool || i < 5 ? c : pool[(Math.random() * pool.length) | 0];
        }).join("") + rest;
        if (k < 1) requestAnimationFrame(frame);
        else { node.data = id + rest; p.removeAttribute("aria-busy"); }
      };
      requestAnimationFrame(frame);
    }).observe(detail, { childList: true });
  }

  // ---- twins: a row and its graph node light together ----
  let twinId = null;
  const markNode = (id) => {
    const cy = typeof state !== "undefined" && state.cy;
    if (cy) { cy.nodes(".twin").removeClass("twin"); if (id) cy.getElementById(id).addClass("twin"); }
    window.vexGraph3d?.hover?.(id);
  };
  const panel = $(".panel");
  if (panel) {
    panel.addEventListener("pointerover", (e) => {
      const row = e.target.closest(".row[data-id]");
      const id = row ? row.dataset.id : null;
      if (id === twinId) return;
      twinId = id; markNode(id);
    });
    panel.addEventListener("pointerleave", () => { if (twinId) { twinId = null; markNode(null); } });
  }
  // advisory rows are buttons for the keyboard too: Enter or Space opens the detail
  panel?.addEventListener("keydown", (e) => {
    const row = (e.key === "Enter" || e.key === " ") && e.target.matches?.(".row[data-id]") ? e.target : null;
    if (row) { e.preventDefault(); row.click(); }
  });
  panel?.addEventListener("focusin", (e) => { const row = e.target.closest?.(".row[data-id]"); if (row && row.dataset.id !== twinId) { twinId = row.dataset.id; markNode(twinId); } });
  addEventListener("vex:hover", (e) => {
    document.querySelectorAll(".row.twin").forEach((r) => r.classList.remove("twin"));
    if (e.detail) document.querySelectorAll(`.row[data-id="${CSS.escape(e.detail)}"]`).forEach((r) => r.classList.add("twin"));
  });

  // ---- "?" opens the shortcuts sheet ----
  const dlg = document.createElement("dialog");
  dlg.id = "keys-dialog";
  dlg.setAttribute("aria-labelledby", "keys-title");
  const row = (keys, what) => `<li><span>${keys.map((k) => `<kbd>${k}</kbd>`).join(" ")}</span><span>${what}</span></li>`;
  const mac = /Mac|iPhone|iPad/.test(navigator.platform);
  dlg.innerHTML = `<form method="dialog" class="keys">
    <h3 id="keys-title">Keyboard</h3>
    <div class="keys-cols">
      <section><h4>Panel</h4><ul>
        ${row(["1", "2", "3", "4"], "Vulnerabilities, Detail, Agent, Cypher")}
        ${row(["←", "→"], "Next tab, when a tab has focus")}
        ${row(["/"], "Write a Cypher query")}
        ${row([mac ? "⌘" : "Ctrl", "Enter"], "Run the query")}
      </ul></section>
      <section><h4>Graph</h4><ul>
        ${row(["H"], "Back to the whole graph")}
        ${row(["F"], "Frame the lit chain")}
        ${row(["O"], "Orbit on or off")}
        ${row(["[", "]"], "Fold the side panels")}
      </ul></section>
    </div>
    <p class="hint"><kbd>?</kbd> opens this sheet, <kbd>Esc</kbd> closes it. Keys are off while you type in a field.</p>
    <button class="btn ghost" value="close">Close</button>
  </form>`;
  document.body.append(dlg);
  watchDialog(dlg);
  const openKeys = () => { if (!dlg.open) dlg.showModal(); };
  $("#keys-open")?.addEventListener("click", openKeys);
  dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest("input, textarea, select, [contenteditable]") || document.querySelector("dialog[open]")) return;
    const order = ["vulns", "detail", "agent", "cypher"];
    if (e.key === "?") openKeys();
    else if (/^[1-4]$/.test(e.key)) $(`.tabs button[data-tab="${order[+e.key - 1]}"]`)?.click();
    else if (e.key === "/") { $('.tabs button[data-tab="cypher"]')?.click(); $("#query")?.focus(); }
    else return;
    e.preventDefault();
  });
})();
