// Story page: smooth scrolling (Lenis, self-hosted in vendor/), the ground shift between sections,
// and the hero's depth planes. Skipped pieces under reduced motion are noted inline.
(() => {
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // The ground follows the section in the middle of the screen: light, surface, or crimson.
  const marked = [...document.querySelectorAll("[data-ground]")];
  if (marked.length && "IntersectionObserver" in window) {
    const live = new Set();
    const apply = () => {
      const on = marked.find((el) => live.has(el));
      document.body.dataset.ground = on ? on.dataset.ground : "";
    };
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => (e.isIntersecting ? live.add(e.target) : live.delete(e.target)));
      apply();
    }, { rootMargin: "-45% 0px -45% 0px" });
    marked.forEach((el) => io.observe(el));
  }

  if (calm) return;

  // Hero planes lag the page by their data-plane rate (0 rides with the page); the copy never moves.
  const planes = [...document.querySelectorAll(".hero [data-plane]")];
  const hero = document.querySelector(".hero");
  if (planes.length && hero) {
    let ticking = false;
    const place = () => {
      ticking = false;
      const y = Math.min(window.scrollY, hero.offsetHeight);
      planes.forEach((el) => { el.style.translate = `0 ${(y * parseFloat(el.dataset.plane)).toFixed(1)}px`; });
    };
    window.addEventListener("scroll", () => { if (!ticking) { ticking = true; requestAnimationFrame(place); } }, { passive: true });
    place();
  }

  if (!window.Lenis) return;
  const nav = document.querySelector("nav");
  window.lenis = new window.Lenis({
    autoRaf: true, lerp: 0.1, wheelMultiplier: 0.95,
    anchors: { offset: -((nav ? nav.getBoundingClientRect().bottom : 70) + 28), duration: 1.2 },
  });
})();
