/* Vexgraph path marquee: data bands that run along SVG text paths.
   Markup: [data-vx-pm] > svg[aria-hidden] > path, plus ul.vx-pm__items.
   Page-wide switch: button[data-vx-motion], window event "vx:motion". */
(function () {
  "use strict";

  var SVGNS = "http://www.w3.org/2000/svg";
  var XLINK = "http://www.w3.org/1999/xlink";
  var SP = " ";
  var SEP = SP + SP + SP + "◆" + SP + SP + SP;
  var ARROW = SP + "→" + SP;
  var EDGE = 60;          /* path runs this far past both edges, in px */
  var PHONE_RATE = 0.7;
  var mqReduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  var mqPhone = window.matchMedia("(max-width: 640px)");

  var bands = [];
  var buttons = [];
  var motionOn = !mqReduce.matches;
  var raf = 0;
  var last = 0;
  var dispatching = false;
  var uid = 0;

  function seg(text, cls) { return { t: text.replace(/ /g, SP), c: cls }; }

  /* far: "GHSA-xxxx pkg@ver"   near: "a → b → c" */
  function segments(item, depth) {
    var out = [];
    if (depth === "near") {
      var hops = item.split(/\s*→\s*/);
      hops.forEach(function (h, i) {
        if (i) out.push(seg(ARROW, "vx-pm__arrow"));
        out.push(seg(h, i === hops.length - 1 && hops.length > 1 ? "vx-pm__leaf" : ""));
      });
    } else {
      var sp = item.indexOf(" ");
      if (sp > 0) {
        out.push(seg(item.slice(0, sp), "vx-pm__id"));
        out.push(seg(item.slice(sp), ""));
      } else {
        out.push(seg(item, ""));
      }
    }
    return out;
  }

  function unitFragment(items, depth) {
    var frag = document.createDocumentFragment();
    items.forEach(function (item) {
      segments(item, depth).concat([seg(SEP, "vx-pm__sep")]).forEach(function (s) {
        var ts = document.createElementNS(SVGNS, "tspan");
        if (s.c) ts.setAttribute("class", s.c);
        ts.textContent = s.t;
        frag.appendChild(ts);
      });
    });
    return frag;
  }

  function Band(el) {
    this.el = el;
    this.depth = el.getAttribute("data-depth") === "near" ? "near" : "far";
    this.dir = el.getAttribute("data-direction") === "right" ? 1 : -1;
    this.speed = parseFloat(el.getAttribute("data-speed")) || 28;
    this.amp = num(el.getAttribute("data-amplitude"), 0.8);
    this.waves = num(el.getAttribute("data-waves"), 1);
    this.phase = num(el.getAttribute("data-phase"), 0);
    this.svg = el.querySelector("svg");
    this.items = Array.prototype.map.call(
      el.querySelectorAll(".vx-pm__items li"),
      function (li) { return li.textContent.replace(/\s+/g, " ").trim(); }
    ).filter(Boolean);
    this.inView = true;
    this.ready = false;
    this.period = 0;
    this.pos = -1;
    this.speedU = 0;
    this.copies = 0;
    if (!this.svg || !this.items.length) return;

    this.svg.setAttribute("aria-hidden", "true");
    this.svg.setAttribute("focusable", "false");
    this.path = this.svg.querySelector("path");
    if (!this.path) {
      this.path = document.createElementNS(SVGNS, "path");
      this.svg.appendChild(this.path);
    }
    if (!this.path.id) this.path.id = "vx-pm-path-" + (++uid);
    this.path.classList.add("vx-pm__path");

    this.text = document.createElementNS(SVGNS, "text");
    this.text.setAttribute("class", "vx-pm__text");
    this.tp = document.createElementNS(SVGNS, "textPath");
    this.tp.setAttribute("href", "#" + this.path.id);
    this.tp.setAttributeNS(XLINK, "xlink:href", "#" + this.path.id);
    this.text.appendChild(this.tp);
    this.svg.appendChild(this.text);

    this.measure = document.createElementNS(SVGNS, "text");
    this.measure.setAttribute("class", "vx-pm__text vx-pm__measure");
    this.measure.setAttribute("x", "0");
    this.measure.setAttribute("y", "-200");
    this.measure.appendChild(unitFragment(this.items, this.depth));
    this.svg.appendChild(this.measure);
    this.ready = true;
  }

  function num(v, d) { var n = parseFloat(v); return isFinite(n) ? n : d; }

  Band.prototype.layout = function () {
    if (!this.ready) return;
    var w = this.svg.clientWidth || this.el.clientWidth;
    var h = this.svg.clientHeight || this.el.clientHeight;
    if (!w || !h) return;

    var fs = parseFloat(window.getComputedStyle(this.text).fontSize) || 14;
    var room = Math.max(0, h / 2 - fs * 0.9);
    var a = room * Math.max(0, Math.min(1, this.amp));
    var lambda = Math.max(w, 900) / Math.max(0.1, this.waves);
    var y0 = h / 2;
    var d = "";
    for (var x = -EDGE; x <= w + EDGE + 0.1; x += 8) {
      var y = y0 + a * Math.sin(2 * Math.PI * (x / lambda + this.phase));
      d += (d ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(2);
    }
    this.path.setAttribute("d", d);

    var oldPeriod = this.period;
    var period = this.measure.getComputedTextLength();
    if (!(period > 0)) return;
    var len = this.path.getTotalLength();
    var copies = Math.ceil(len / period) + 2;
    if (copies !== this.copies || period !== this.straight) {
      this.straight = period;
      while (this.tp.firstChild) this.tp.removeChild(this.tp.firstChild);
      var unit = unitFragment(this.items, this.depth);
      for (var i = 0; i < copies; i++) this.tp.appendChild(unit.cloneNode(true));
      this.copies = copies;
    }
    /* glyphs on a path advance in slightly different steps than straight
       text, so take the period from the path text itself for a clean seam */
    try {
      var onPath = this.text.getSubStringLength(0, this.measure.getNumberOfChars());
      if (onPath > 0 && Math.abs(onPath - period) < period * 0.01) period = onPath;
    } catch (err) { /* keep the straight measure */ }
    this.period = period;

    if (this.pos < 0 || !oldPeriod) {
      /* first placement: a whole item starts just inside the left edge */
      var lead = Math.min(EDGE + 16, period);
      this.pos = this.dir < 0 ? period - lead : lead;
    } else {
      this.pos = (this.pos / oldPeriod) * period;
    }

    var ctm = this.svg.getScreenCTM();
    var scale = ctm ? Math.hypot(ctm.a, ctm.b) || 1 : 1;
    this.speedU = this.speed * (mqPhone.matches ? PHONE_RATE : 1) / scale;
    this.apply();
  };

  Band.prototype.apply = function () {
    var p = this.period;
    var m = ((this.pos % p) + p) % p;
    var off = this.dir < 0 ? -m : m - p;
    var so = this.tp.startOffset && this.tp.startOffset.baseVal;
    if (so) so.value = off;
    else this.tp.setAttribute("startOffset", off.toFixed(2));
  };

  Band.prototype.running = function () {
    return this.ready && this.period > 0 && this.inView && motionOn && !document.hidden;
  };

  function tick(t) {
    raf = 0;
    var dt = last ? Math.min((t - last) / 1000, 0.05) : 0;
    last = t;
    var any = false;
    for (var i = 0; i < bands.length; i++) {
      var b = bands[i];
      if (!b.running()) continue;
      any = true;
      if (dt) {
        b.pos = (b.pos + b.speedU * dt) % b.period;
        b.apply();
      }
    }
    if (any) raf = window.requestAnimationFrame(tick);
    else last = 0;
  }

  function kick() {
    if (raf) return;
    for (var i = 0; i < bands.length; i++) {
      if (bands[i].running()) {
        last = 0;
        raf = window.requestAnimationFrame(tick);
        return;
      }
    }
  }

  function syncButtons() {
    document.documentElement.setAttribute("data-vx-motion-state", motionOn ? "on" : "off");
    buttons.forEach(function (btn) {
      var label = btn.querySelector(".vx-motion__label") || btn;
      label.textContent = motionOn ? "Pause motion" : "Play motion";
      btn.setAttribute("data-vx-state", motionOn ? "on" : "off");
    });
  }

  /* one entry point for the button, the API and the page event */
  function setMotion(on, announce) {
    on = !!on;
    var changed = on !== motionOn;
    motionOn = on;
    syncButtons();
    if (announce && !dispatching) {
      dispatching = true;
      try {
        window.dispatchEvent(new CustomEvent("vx:motion", {
          detail: { on: on, user: true, source: "vx-marquee" }
        }));
      } finally {
        dispatching = false;
      }
    }
    if (changed && on) kick();
  }

  window.addEventListener("vx:motion", function (e) {
    if (dispatching) return;
    var d = e.detail || {};
    if (typeof d.on !== "boolean") return;
    /* a page-level "on" does not override reduced motion unless a person asked */
    if (d.on && mqReduce.matches && !d.user) return;
    setMotion(d.on, false);
  });

  function onReduceChange() { setMotion(!mqReduce.matches, true); }
  if (mqReduce.addEventListener) mqReduce.addEventListener("change", onReduceChange);
  else if (mqReduce.addListener) mqReduce.addListener(onReduceChange);

  function relayoutAll() { bands.forEach(function (b) { b.layout(); }); kick(); }
  if (mqPhone.addEventListener) mqPhone.addEventListener("change", relayoutAll);
  else if (mqPhone.addListener) mqPhone.addListener(relayoutAll);

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) kick();
  });

  var io = "IntersectionObserver" in window ? new IntersectionObserver(function (entries) {
    entries.forEach(function (en) {
      var b = en.target.__vxpm;
      if (b) b.inView = en.isIntersecting;
    });
    kick();
  }, { rootMargin: "80px 0px" }) : null;

  var ro = "ResizeObserver" in window ? new ResizeObserver(function (entries) {
    entries.forEach(function (en) {
      var b = en.target.__vxpm;
      if (b) b.layout();
    });
    kick();
  }) : null;
  if (!ro) window.addEventListener("resize", relayoutAll);

  function scan() {
    Array.prototype.forEach.call(document.querySelectorAll("[data-vx-pm]"), function (el) {
      if (el.__vxpm) return;
      var b = new Band(el);
      el.__vxpm = b;
      if (!b.ready) return;
      bands.push(b);
      b.layout();
      if (io) io.observe(el);
      if (ro) ro.observe(el);
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-vx-motion]"), function (btn) {
      if (buttons.indexOf(btn) !== -1) return;
      buttons.push(btn);
      if (btn.tagName === "BUTTON" && !btn.getAttribute("type")) btn.setAttribute("type", "button");
      btn.addEventListener("click", function () { setMotion(!motionOn, true); });
    });
    syncButtons();
    kick();
  }

  function init() {
    scan();
    if (document.fonts) {
      if (document.fonts.ready) document.fonts.ready.then(relayoutAll);
      if (document.fonts.addEventListener) document.fonts.addEventListener("loadingdone", relayoutAll);
    }
  }

  window.vxMarquee = {
    pauseAll: function () { setMotion(false, true); },
    playAll: function () { setMotion(true, true); },
    isOn: function () { return motionOn; },
    refresh: function () { scan(); relayoutAll(); }
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
