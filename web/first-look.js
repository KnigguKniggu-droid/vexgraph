// First look: the first time someone lands on the qs advisory, three short captions (8 words at most) over the
// stage say what Vexgraph just did, while the qs chain lights up one hop at a time in 3D.
// Numbers come from the project's own funnel, never from this file. It never blocks a click:
// the captions take no pointer events, any key, click, wheel or touch ends them, and they run
// once per browser session. With reduced motion only the last caption shows, without movement.
(() => {
  const $ = (s) => document.querySelector(s);
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const STORY = "GHSA-hrpp-h998-j3pp";
  const seen = () => { try { return sessionStorage.getItem("vexgraph-first-look") === "1"; } catch (e) { return false; } };
  const mark = () => { try { sessionStorage.setItem("vexgraph-first-look", "1"); } catch (e) {} };
  if (seen() || !window.matchMedia("(min-width: 1201px)").matches) return;
  const asked = new URLSearchParams(location.search).get("vuln");
  if (asked && asked !== STORY) return;  // a deep link to another advisory goes straight there

  const stage = $(".canvas");
  if (!stage) return;
  const box = document.createElement("div");
  box.className = "first-look"; box.setAttribute("role", "status"); box.setAttribute("aria-live", "polite");
  box.innerHTML = `<div class="fl-line"></div><div class="fl-meta"><span class="fl-step"></span><i class="fl-bar"><b></b></i><button type="button" class="fl-skip">Skip</button></div>`;
  const line = box.querySelector(".fl-line"), step = box.querySelector(".fl-step"), bar = box.querySelector(".fl-bar b");

  let over = false;
  function end() {
    if (over) return;
    over = true; mark();
    document.body.classList.remove("fl-on");
    box.classList.add("out");
    setTimeout(() => box.remove(), calm.matches ? 0 : 450);
    ["pointerdown", "wheel", "keydown", "touchstart"].forEach((t) => window.removeEventListener(t, end, true));
  }
  box.querySelector(".fl-skip").addEventListener("click", end);
  // Any input, even before the captions appear, means the visitor is already exploring.
  ["pointerdown", "wheel", "keydown", "touchstart"].forEach((t) => window.addEventListener(t, end, { capture: true, passive: true }));

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  async function ready() {  // the summary, the qs detail and its lit chain are all on screen
    for (let i = 0; i < 120; i++) {
      if (typeof state !== "undefined" && state.vuln === STORY && state.lit && $(".funnel")) return true;
      await wait(150);
    }
    return false;
  }
  async function show(i, n, html, hold) {
    if (over) return;
    step.textContent = `${i} / ${n}`;
    line.classList.remove("in"); void line.offsetWidth;
    line.innerHTML = html; line.classList.add("in");
    bar.style.transition = "none"; bar.style.width = `${((i - 1) / n) * 100}%`; void bar.offsetWidth;
    bar.style.transition = `width ${hold}ms linear`; bar.style.width = `${(i / n) * 100}%`;
    await wait(hold);
  }

  (async () => {
    if (!(await ready()) || over || state.project !== "owasp-nodegoat") return;
    const ov = await api(`/api/projects/${encodeURIComponent(state.project)}`).catch(() => null);
    const f = ov?.funnel;
    if (!f || over) return;
    const chains = state.lit[0] || [];
    const chain = chains.find((c) => c.some((k) => /:express@/.test(k))) || chains[0] || [];
    const b = (x) => `<b>${Number(x).toLocaleString()}</b>`;
    const beats = [
      `A scanner flags ${b(f.advisories)} advisories in NodeGoat.`,
      `Rules close ${b(f.tier1)} of them, with no AI.`,
      `qs stays open because Express parses every query.`,
    ];
    // Sit where the hero question sits: just above the Query / Simulate / Agent shortcuts, over the
    // sea and clear of the chain; under the graph header if the shortcuts are hidden.
    const sb = stage.getBoundingClientRect(), go = $(".intro .intro-go"), head = $(".canvas-head");
    if (go && go.offsetParent) box.style.bottom = `${Math.round(sb.bottom - go.getBoundingClientRect().top + 12)}px`;
    else if (head) box.style.top = `${Math.round(head.getBoundingClientRect().bottom - sb.top + 14)}px`;
    stage.append(box);
    document.body.classList.add("fl-on");  // the hero line steps aside while the captions run
    if (calm.matches) { await show(3, 3, beats[2], 6000); return end(); }
    await show(1, 3, beats[0], 2600);
    await show(2, 3, beats[1], 2800);
    if (over) return;
    const traced = window.vexGraph3d?.trace([...chain, STORY], 460);
    await show(3, 3, beats[2], 4200);
    await traced;
    if (!over) await wait(600);
    end();
  })();
})();
