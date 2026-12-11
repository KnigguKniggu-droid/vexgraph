// Smooth, weighted scrolling for the story page (Lenis, self-hosted in vendor/).
// The nav links glide to their sections below the fixed bar. Skipped when the visitor prefers reduced motion.
(() => {
  if (!window.Lenis || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const nav = document.querySelector("nav");
  window.lenis = new window.Lenis({
    autoRaf: true, lerp: 0.1, wheelMultiplier: 0.95,
    anchors: { offset: -((nav ? nav.getBoundingClientRect().bottom : 70) + 28), duration: 1.2 },
  });
})();
