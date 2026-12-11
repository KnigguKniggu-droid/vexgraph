// Presentation layer over app.js output: Cypher syntax highlighting, data-tool result tables,
// and grouping the Detail panel into sections. It only reshapes markup app.js already rendered.
(() => {
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  /* ---------- Cypher editor with highlighting ---------- */
  const KW = /\b(MATCH|OPTIONAL|WHERE|RETURN|WITH|ORDER|BY|LIMIT|SKIP|AS|AND|OR|NOT|IN|IS|NULL|DISTINCT|UNWIND|CALL|YIELD|UNION|ALL|CASE|WHEN|THEN|ELSE|END|DESC|ASC|EXISTS|CONTAINS|STARTS|ENDS|COUNT|COLLECT|SEARCH|shortestPath|allShortestPaths|size|length|nodes|relationships|coalesce|any|none|single|labels|type|toLower|toUpper|head|last|min|max|sum|avg|true|false)\b/g;
  function highlight(src) {
    const out = [];
    const re = /(\/\/[^\n]*)|('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|(\$\w+)|(:\s*[A-Z_][A-Za-z_]*)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_]\w*)|(-\[|\]->|\]-|<-\[|->|<-|\*\d*\.\.\d*)|([\s\S])/g;
    let m;
    while ((m = re.exec(src))) {
      const [t, com, str, par, lab, num, word, arrow] = m;
      if (com) out.push(`<i class="t-com">${esc(com)}</i>`);
      else if (str) out.push(`<i class="t-str">${esc(str)}</i>`);
      else if (par) out.push(`<i class="t-par">${esc(par)}</i>`);
      else if (lab) out.push(`<i class="t-lab">${esc(lab)}</i>`);
      else if (num) out.push(`<i class="t-num">${esc(num)}</i>`);
      else if (word) out.push(KW.test(word) ? `<i class="t-kw">${esc(word)}</i>` : esc(word)), (KW.lastIndex = 0);
      else if (arrow) out.push(`<i class="t-arr">${esc(arrow)}</i>`);
      else out.push(esc(t));
    }
    return out.join("") + "\n";
  }
  const ta = $("#query");
  if (ta) {
    const wrap = document.createElement("div");
    wrap.className = "code-edit";
    const pre = document.createElement("pre");
    pre.className = "code-hl"; pre.setAttribute("aria-hidden", "true");
    ta.before(wrap); wrap.append(pre, ta);
    const head = document.createElement("div");
    head.className = "code-head";
    head.innerHTML = `<span class="dots"><i></i><i></i><i></i></span><span>query.cypher</span><span class="code-mode">read-only</span>`;
    wrap.before(head);
    const paint = () => { pre.innerHTML = highlight(ta.value); pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; };
    ta.addEventListener("input", paint);
    ta.addEventListener("scroll", () => { pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; });
    $("#examples")?.addEventListener("click", () => setTimeout(paint, 0));
    // app.js sets the value directly for examples and deep links.
    const desc = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value");
    Object.defineProperty(ta, "value", { get() { return desc.get.call(this); }, set(v) { desc.set.call(this, v); paint(); } });
    paint();
    ta.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); $("#run")?.click(); } });
    $("#run")?.setAttribute("title", "Run (Ctrl+Enter)");
  }

  /* ---------- results like a data tool ---------- */
  function dressResult() {
    const table = $("#result table");
    if (!table || table.dataset.dressed) return;
    table.dataset.dressed = "1";
    const rows = [...table.rows];
    const n = rows[0] ? rows[0].cells.length : 0;
    for (let c = 0; c < n; c++) {
      const vals = rows.slice(1).map((r) => r.cells[c]?.textContent.trim() || "");
      if (vals.length && vals.every((v) => v === "" || /^-?\d+(\.\d+)?$/.test(v))) rows.forEach((r) => r.cells[c]?.classList.add("num"));
    }
    rows.slice(1).forEach((r) => [...r.cells].forEach((td) => {
      const t = td.textContent;
      if (t.length > 60) td.title = t;
      if (/^\[.*\]$/.test(t.trim())) {
        try {
          const arr = JSON.parse(t);
          if (Array.isArray(arr) && arr.length > 1 && arr.every((x) => typeof x === "string")) td.innerHTML = `<span class="path-cell">${arr.map((x) => `<b>${esc(x)}</b>`).join('<i aria-hidden="true"></i>')}</span>`;
        } catch (e) {}
      }
      if (/^(GHSA|CVE|PYSEC)-/.test(t.trim())) td.classList.add("id");
    }));
    const scroller = document.createElement("div");
    scroller.className = "table-scroll"; scroller.setAttribute("data-lenis-prevent-horizontal", "");
    table.before(scroller); scroller.append(table);
    const meta = $("#result > p.hint");
    if (meta) meta.classList.add("result-meta");
  }
  new MutationObserver(dressResult).observe($("#result"), { childList: true });

  /* ---------- Detail panel in sections ---------- */
  const ICON = [
    [/reach it|uses it|Imports|Where your code/i, "reach"],
    [/gets in|installed|chain/i, "chain"],
    [/VEX|decision/i, "vex"],
    [/upgrade|plan/i, "upgrade"],
    [/elsewhere|vector|Same bug/i, "similar"],
    [/Blast radius/i, "blast"],
    [/Vulnerabilities/i, "vuln"],
  ];
  function sectionize() {
    const d = $("#detail");
    if (!d || d.querySelector(":scope > section.sec")) return;
    const kids = [...d.children];
    if (!kids.some((k) => k.tagName === "H4")) return;
    let sec = null;
    for (const k of kids) {
      if (k.tagName === "H4") {
        sec = document.createElement("section");
        sec.className = "sec";
        const hit = ICON.find(([re]) => re.test(k.textContent));
        sec.dataset.icon = hit ? hit[1] : "dot";
        k.before(sec);
      }
      if (sec) sec.append(k);
    }
  }
  new MutationObserver(sectionize).observe($("#detail"), { childList: true });
  sectionize(); // the detail may already be drawn (deep links, cached store)
})();
