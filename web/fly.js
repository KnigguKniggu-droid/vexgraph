/* qs flythrough (#trap): a scroll-driven camera through a CSS 3D scene.
   Classic script, no dependencies. Exposes window.vxFly. */
(function () {
  "use strict";
  var root = document.querySelector(".vx-fly");
  if (!root) return;
  var stage = root.querySelector(".vx-fly-stage");
  var world = root.querySelector(".vx-fly-world");
  if (!stage || !world) return;

  var reduceMq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  var can3d = !!(window.CSS && CSS.supports && CSS.supports("transform-style", "preserve-3d"));

  var S = Math.sin, C = Math.cos, PI = Math.PI;
  function clamp(x, a, b) { return x < a ? a : x > b ? b : x; }
  function lerp(a, b, t) { return a + (b - a) * t; }
  function smooth(e0, e1, x) { var t = clamp((x - e0) / (e1 - e0), 0, 1); return t * t * (3 - 2 * t); }
  function ease(t) { return t * t * t * (t * (t * 6 - 15) + 10); }
  function add(a, b) { return [a[0] + b[0], a[1] + b[1], a[2] + b[2]]; }
  function sub(a, b) { return [a[0] - b[0], a[1] - b[1], a[2] - b[2]]; }
  function mul(a, k) { return [a[0] * k, a[1] * k, a[2] * k]; }
  function len(a) { return Math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]); }
  // CSS rotateY / rotateX applied to a column vector
  function ry(v, a) { var c = C(a), s = S(a); return [v[0] * c + v[2] * s, v[1], -v[0] * s + v[2] * c]; }
  function rx(v, a) { var c = C(a), s = S(a); return [v[0], v[1] * c - v[2] * s, v[1] * s + v[2] * c]; }

  /* camera: target t, distance d, yaw, pitch. World transform:
     translateZ(P-d) rotateX(pitch) rotateY(yaw) translate3d(-t). Eye sits at stage (0,0,P). */
  var P = 1000;
  function camR(cam, v) { return ry(rx(v, -cam.pitch), -cam.yaw); } // view axes -> world
  function eye(cam) { return add(cam.t, camR(cam, [0, 0, cam.d])); }
  function toView(cam, w) { var v = rx(ry(sub(w, cam.t), cam.yaw), cam.pitch); v[2] += P - cam.d; return v; }
  // world point that appears at screen (sx, sy) px from centre, dep px in front of the eye
  function at(cam, sx, sy, dep) {
    var v = [sx * dep / P, sy * dep / P, P - dep - (P - cam.d)];
    return add(cam.t, camR(cam, v));
  }
  function camFromEye(e, yaw, pitch, d) {
    var c = { t: [0, 0, 0], d: d, yaw: yaw, pitch: pitch };
    c.t = sub(e, camR(c, [0, 0, d]));
    return c;
  }
  function fwd(cam) { return camR(cam, [0, 0, -1]); }

  function q(sel) { return root.querySelector(sel); }
  var planes = {
    intro: q('[data-vx-plane="intro"]'), project: q('[data-vx-plane="project"]'), t1: q('[data-vx-plane="t1"]'),
    express: q('[data-vx-plane="express"]'), t2: q('[data-vx-plane="t2"]'), code: q('[data-vx-plane="code"]'),
    qs: q('[data-vx-plane="qs"]'), t4: q('[data-vx-plane="t4"]'), end: q('[data-vx-plane="end"]')
  };
  for (var k in planes) if (!planes[k]) return;
  var ghosts = Array.prototype.slice.call(root.querySelectorAll(".vx-fly-ghost"));
  var edges = Array.prototype.slice.call(root.querySelectorAll("[data-vx-edge]"));
  var tags = Array.prototype.slice.call(root.querySelectorAll("[data-vx-tag]"));
  var ring = q('[data-vx-ring="express"]');
  var hitLine = q(".vx-fly-hit");

  var L = null;          // layout: cameras, keyframes, placed planes
  var on3d = false;
  var motionOn = true, visible = false, raf = 0, last = 0;
  var cur = 0, target = 0, lastKey = "";

  function rot(cam) { return " rotateY(" + (-cam.yaw) + "rad) rotateX(" + (-cam.pitch) + "rad)"; }
  function tr(w) { return "translate3d(" + w[0].toFixed(1) + "px," + w[1].toFixed(1) + "px," + w[2].toFixed(1) + "px)"; }

  function layout() {
    var W = stage.clientWidth || window.innerWidth, H = stage.clientHeight || window.innerHeight;
    var narrow = W <= 1000; // stacked composition: text under each node
    root.classList.toggle("vx-fly--stacked", narrow);
    P = narrow ? 760 : clamp(Math.round(W * 0.72), 900, 1150);
    stage.style.setProperty("--vx-p", P + "px");
    // screen slots (px from centre) for a node and its text at each station
    var nodeS = narrow ? [0, -0.25 * H] : [-Math.min(310, 0.21 * W), -10];
    var textS = narrow ? [0, 0.1 * H] : [Math.min(260, 0.18 * W), 0];

    var N0 = [0, 0, 0];
    var cam1 = { t: [0, 0, 0], d: P, yaw: 0, pitch: -0.07 };
    cam1.t = sub(N0, camR(cam1, [nodeS[0], nodeS[1], 0]));
    var cam0 = { t: [0, 0, 0], d: 2.7 * P, yaw: narrow ? 0.05 : -0.08, pitch: -0.22 };
    var n0s = narrow ? [-0.14 * W, 0.02 * H] : [0.04 * W, 0.2 * H];
    cam0.t = sub(N0, camR(cam0, [n0s[0] * cam0.d / P, n0s[1] * cam0.d / P, 0]));

    function stationCam(node, yaw, pitch) {
      var c = { t: [0, 0, 0], d: P, yaw: yaw, pitch: pitch };
      c.t = sub(node, camR(c, [nodeS[0], nodeS[1], 0]));
      return c;
    }
    function heading(from, to) { var d = sub(to, from); return Math.atan2(d[0], -d[2]); }
    var e1 = eye(cam1);
    // seen from the project, the chain recedes to the upper right
    var N1 = at(cam1, narrow ? 0.3 * W : 0.36 * W, -0.3 * H, 2.3 * P);
    var N2 = at(cam1, narrow ? 0.38 * W : 0.43 * W, -0.42 * H, 4.2 * P);

    var y2 = heading(e1, N1) + (narrow ? 0.1 : 0.22);
    var cam2 = stationCam(N1, y2, -0.06);
    var cam2a = { t: cam2.t, d: P, yaw: y2 + 0.18, pitch: -0.05 };
    var cam2b = { t: cam2.t, d: P, yaw: y2 - 0.18, pitch: -0.08 };

    // dive: the eye ends just past the express node, the code sheet a camera-distance ahead
    var e3 = add(N1, mul(fwd(cam2b), 0.4 * P));
    var cam3 = camFromEye(e3, cam2b.yaw - 0.15, -0.14, P);
    var codeW = cam3.t;

    var cam4 = stationCam(N2, heading(e3, N2) + (narrow ? 0.05 : 0.2), -0.05);

    // the reveal: look across the chain, fit it in the upper part of the frame
    var dir = sub(N2, N0);
    var yawF = narrow ? Math.atan2(dir[0], -dir[2]) + 0.25 : Math.atan2(dir[2], dir[0]) + 0.3;
    var camF = { t: mul(add(add(N0, N2), add(N1, codeW)), 0.25), d: 3 * P, yaw: yawF, pitch: narrow ? -0.55 : -0.3 };
    var pts = [N0, N1, N2, codeW];
    var boxW = (narrow ? 0.3 : 0.38) * W, boxH = (narrow ? 0.18 : 0.2) * H, cy = (narrow ? -0.22 : -0.13) * H;
    for (var it = 0; it < 6; it++) {
      var minX = 1e9, maxX = -1e9, minY = 1e9, maxY = -1e9;
      for (var i = 0; i < pts.length; i++) {
        var v = toView(camF, pts[i]), dep = P - v[2], sx = v[0] * P / dep, sy = v[1] * P / dep;
        minX = Math.min(minX, sx); maxX = Math.max(maxX, sx); minY = Math.min(minY, sy); maxY = Math.max(maxY, sy);
      }
      var k = Math.max((maxX - minX) / 2 / boxW, (maxY - minY) / 2 / boxH);
      // shift target so the chain is centred on (0, cy), then scale distance to fit
      var shift = [(minX + maxX) / 2 * camF.d / P, ((minY + maxY) / 2 - cy) * camF.d / P, 0];
      camF.t = add(camF.t, camR(camF, shift));
      camF.d *= k;
    }

    var place = {
      intro: { w: narrow ? at(cam0, 0, 0.27 * H, P) : at(cam0, -0.16 * W, -0.15 * H, P), cam: cam0 },
      project: { w: N0, cam: cam1, node: true },
      t1: { w: at(cam1, textS[0], textS[1], P), cam: cam1 },
      express: { w: N1, cam: cam2, node: true },
      t2: { w: at(cam2, textS[0], textS[1], P), cam: cam2 },
      code: { w: codeW, cam: cam3 },
      qs: { w: N2, cam: cam4, node: true },
      t4: { w: at(cam4, textS[0], textS[1], P), cam: cam4 },
      end: { w: at(camF, 0, narrow ? 0.2 * H : 0.24 * H, P), cam: camF }
    };

    // keyframes: progress -> camera; "eye" segments move the eye in a straight line (the dive)
    var keys = [
      [0.00, cam0], [0.13, cam1], [0.22, cam1],
      [0.33, cam2a], [0.45, cam2b, "orbit"],
      [0.55, cam3, "eye"], [0.63, cam3],
      [0.73, cam4, "eye"], [0.80, cam4],
      [0.92, camF], [1.00, camF]
    ];
    var grounds = [
      [0.00, "#f3f4f6"], [0.22, "#f3f4f6"], [0.30, "#ebecee"], [0.635, "#ebecee"],
      [0.68, "#d4163a"], [0.81, "#d4163a"], [0.87, "#f3f4f6"], [1.00, "#f3f4f6"]
    ];

    L = { W: W, H: H, narrow: narrow, place: place, keys: keys, grounds: grounds, cams: { c0: cam0, c1: cam1, c2: cam2, c3: cam3, c4: cam4, cF: camF } };
    for (var name in place) {
      var pl = place[name], el = planes[name];
      pl.home = eye(pl.cam);
      pl.el = el;
      if (pl.node) {
        var dot = el.querySelector(".vx-fly-dot");
        pl.anchor = "translate(-50%," + (-(dot ? dot.offsetHeight / 2 : 0)) + "px)";
      } else {
        el.style.transform = tr(pl.w) + rot(pl.cam) + " translate(-50%,-50%)";
      }
      pl.o = -1; pl.b = -1;
    }

    // edges (two crossed ribbons, see CSS) and their labels
    var lineEnd = codeW;
    if (hitLine) { // just past the end of line 292 on the code sheet
      var code = planes.code, fs = parseFloat(getComputedStyle(hitLine).fontSize) || 13;
      var y = hitLine.offsetTop + hitLine.offsetHeight / 2 - code.offsetHeight / 2;
      var x = -code.offsetWidth / 2 + hitLine.offsetLeft + (hitLine.textContent.length + 4) * fs * 0.6 + 12;
      lineEnd = at(cam3, x, y, P);
    }
    var ends = { project: N0, express: N1, qs: N2, code: lineEnd };
    L.tags = [];
    edges.forEach(function (el) {
      var ab = el.getAttribute("data-vx-edge").split(" "), a = ends[ab[0]], b = ends[ab[1]];
      var d = sub(b, a), l = len(d);
      var ty = Math.atan2(-d[2], d[0]), tz = Math.asin(clamp(d[1] / l, -1, 1));
      el.style.width = l.toFixed(1) + "px";
      el.style.transform = tr(a) + " rotateY(" + ty + "rad) rotateZ(" + tz + "rad)";
    });
    tags.forEach(function (el) {
      var ab = el.getAttribute("data-vx-tag").split(" ");
      var m = mul(add(ends[ab[0]], ends[ab[1]]), 0.5);
      L.tags.push({ el: el, w: add(m, [0, -0.05 * P, 0]), o: -1 });
    });
    if (ring) ring.style.transform = tr(N1) + " rotateX(" + (PI / 2 - 0.12) + "rad)";

    // ghosts: the other direct dependencies, set deep behind their parent and clear of the text slot
    var gp = 0, ge = 0, pushed = 0;
    L.ghosts = [];
    L.ends = [N0, N1, N2, codeW];
    ghosts.forEach(function (el) {
      var g = el.getAttribute("data-vx-g"), cam, n, a, r, w;
      if (g === "express") { cam = cam2; n = ge++; } else { cam = cam1; n = gp++; }
      a = n * 2.39996 + (g === "express" ? 1 : 0);
      r = 0.3 + 0.7 * ((n * 0.618 + 0.2) % 1);
      var sx = nodeS[0] - 0.12 * W + C(a) * r * 0.5 * W, sy = S(a) * r * 0.48 * H;
      if (sx > nodeS[0] + 0.1 * W) sx = nodeS[0] - (sx - nodeS[0]);
      // keep each label (as seen from its station camera) clear of the text slot and the node's own label
      var dep = (1.6 + 1.4 * ((n * 0.382) % 1)) * P, kz = P / dep;
      var gl = (el.textContent.length * 13.2 + 28) * kz, gh = 24 * kz;
      if (sx + gl > textS[0] - 40) sx = textS[0] - 40 - gl;
      if (sx < nodeS[0] + 200 && sx + gl > nodeS[0] - 200 && sy + gh / 2 > nodeS[1] - 60 && sy - gh / 2 < nodeS[1] + 130) {
        var off = 20 + 0.055 * H * (pushed++ % 6);
        sy = sy < nodeS[1] + 35 ? nodeS[1] - 60 - gh / 2 - off : nodeS[1] + 130 + gh / 2 + off;
      }
      w = at(cam, sx, sy, dep);
      el.style.transform = tr(w) + rot(cam) + " translate(-8px,-50%)";
      L.ghosts.push({ el: el, w: w, o: -1, k: 0.4 });
    });
    lastKey = "";
  }

  function camAt(p) {
    var ks = L.keys, i = 0;
    while (i < ks.length - 2 && p > ks[i + 1][0]) i++;
    var a = ks[i], b = ks[i + 1];
    var t = ease(clamp((p - a[0]) / (b[0] - a[0]), 0, 1));
    var A = a[1], B = b[1];
    if (A === B) return A;
    var yaw = lerp(A.yaw, B.yaw, t), pitch = lerp(A.pitch, B.pitch, t), d = lerp(A.d, B.d, t);
    if (b[2] === "eye") {
      var e = add(eye(A), mul(sub(eye(B), eye(A)), t));
      return camFromEye(e, yaw, pitch, d);
    }
    return { t: add(A.t, mul(sub(B.t, A.t), t)), d: d, yaw: yaw, pitch: pitch };
  }

  function hex(h) { return [parseInt(h.substr(1, 2), 16), parseInt(h.substr(3, 2), 16), parseInt(h.substr(5, 2), 16)]; }
  function groundAt(p) {
    var gs = L.grounds, i = 0;
    while (i < gs.length - 2 && p > gs[i + 1][0]) i++;
    var a = gs[i], b = gs[i + 1], t = smooth(a[0], b[0], p);
    var ca = hex(a[1]), cb = hex(b[1]);
    return [lerp(ca[0], cb[0], t), lerp(ca[1], cb[1], t), lerp(ca[2], cb[2], t)];
  }
  function lum(c) {
    function ch(x) { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }
    return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2]);
  }

  function fade(d, o) {
    o = Math.round(o * 50) / 50;
    if (o !== d.o) { d.o = o; d.el.style.opacity = o === 1 ? "" : o * (d.k || 1); }
  }

  function render(p) {
    var cam = camAt(p);
    world.style.transform = "translateZ(" + (P - cam.d).toFixed(1) + "px) rotateX(" + cam.pitch + "rad) rotateY(" + cam.yaw + "rad) " + tr(mul(cam.t, -1));

    var g = groundAt(p), dark = lum(g) < 0.3;
    var key = g.map(Math.round).join(",") + (dark ? "d" : "l");
    if (key !== lastKey) {
      lastKey = key;
      stage.style.setProperty("--vx-ground-now", "rgb(" + g.map(Math.round).join(",") + ")");
      stage.style.setProperty("--vx-fg", dark ? "#f3f4f6" : "#221010");
      stage.style.setProperty("--vx-fg-mute", dark ? "#f3f4f6" : "#7b6363");
      stage.style.setProperty("--vx-accent", dark ? "#f3f4f6" : "#d00e37");
      stage.style.setProperty("--vx-line", dark ? "rgba(243,244,246,.5)" : "#cac6c7");
    }

    var E = eye(cam), reveal = smooth(0.84, 0.95, p);
    var grow = reveal > 0 ? " scale(" + (1 + reveal * (L.narrow ? 1.6 : 0.7)).toFixed(3) + ")" : "";
    for (var name in L.place) {
      var pl = L.place[name], el = pl.el;
      var v = toView(cam, pl.w), depth = P - v[2];
      var near = pl.node ? smooth(0.3 * P, 0.65 * P, depth) : smooth(0.12 * P, 0.4 * P, depth);
      var o, b = 0;
      if (pl.node) {
        el.style.transform = tr(pl.w) + rot(cam) + grow + " " + pl.anchor;
        o = near;
      } else {
        var dist = len(sub(E, pl.home));
        var f = 1 - smooth(0.22 * P, 1.05 * P, dist);
        if (name === "code") f = Math.max(f, 0.85 * reveal);
        o = f * near;
        b = (1 - f) * 7;
      }
      o = Math.round(o * 100) / 100; b = Math.round(b * 4) / 4;
      if (o !== pl.o) { el.style.opacity = o; pl.o = o; }
      if (b !== pl.b) { el.style.filter = b > 0.3 ? "blur(" + b + "px)" : ""; pl.b = b; }
    }
    // decoration: tags and ghosts fade when close; edges dim while a station is held
    for (var i = 0; i < L.tags.length; i++) {
      var tg = L.tags[i], tv = toView(cam, tg.w);
      tg.el.style.transform = tr(tg.w) + rot(cam) + grow + " translate(-50%,-50%)";
      fade(tg, smooth(1.1 * P, 1.7 * P, P - tv[2]));
    }
    for (i = 0; i < L.ghosts.length; i++) {
      var gh = L.ghosts[i];
      // held back on the title frame so nothing crosses the heading
      fade(gh, smooth(0.6 * P, 1.1 * P, P - toView(cam, gh.w)[2]) * smooth(0.03, 0.11, p));
    }
    var dmin = 1e9;
    for (i = 0; i < L.ends.length; i++) dmin = Math.min(dmin, len(sub(E, L.ends[i])));
    var eo = ((L.narrow ? 0 : 0.22) + (L.narrow ? 1 : 0.78) * smooth(1.1 * P, 1.7 * P, dmin)).toFixed(2);
    if (eo !== L.eo) { L.eo = eo; stage.style.setProperty("--vx-edge-o", eo); }
  }

  function progress() {
    var r = root.getBoundingClientRect(), total = r.height - (window.innerHeight || stage.clientHeight);
    return total > 0 ? clamp(-r.top / total, 0, 1) : 0;
  }

  function frame(now) {
    raf = 0;
    if (!running()) return;
    var dt = last ? Math.min(0.1, (now - last) / 1000) : 0.016;
    last = now;
    target = progress();
    var diff = target - cur;
    if (Math.abs(diff) > 0.0004) cur += diff * (1 - Math.exp(-dt * 9));
    else cur = target;
    if (cur !== api.shown) { render(cur); api.shown = cur; }
    raf = requestAnimationFrame(frame);
  }
  function running() { return on3d && motionOn && visible && !document.hidden; }
  function kick() {
    if (running() && !raf) { last = 0; raf = requestAnimationFrame(frame); }
    else if (!running() && raf) { cancelAnimationFrame(raf); raf = 0; }
  }

  function enable() {
    if (on3d) return;
    on3d = true;
    root.classList.add("vx-fly--3d");
    layout();
    cur = target = progress();
    render(cur); api.shown = cur;
    kick();
  }
  function disable() {
    if (!on3d) return;
    on3d = false;
    kick();
    root.classList.remove("vx-fly--3d", "vx-fly--stacked");
    var all = root.querySelectorAll("[style]");
    for (var i = 0; i < all.length; i++) all[i].removeAttribute("style");
    stage.removeAttribute("style");
    world.removeAttribute("style");
  }
  function decide() { if (can3d && !reduceMq.matches) enable(); else disable(); }

  var api = window.vxFly = {
    shown: -1,
    // snap the camera to the current scroll position (tests, anchors)
    jump: function () { if (!on3d) return; cur = target = progress(); render(cur); api.shown = cur; },
    state: function () { return { on3d: on3d, motion: motionOn, visible: visible, running: !!raf, progress: cur, target: target }; },
    layout: function () { return L; },
    // screen position [x, y, scale] of every plane as seen from each station camera
    proj: function () {
      var out = {};
      for (var c in L.cams) {
        out[c] = {};
        for (var n in L.place) {
          var v = toView(L.cams[c], L.place[n].w), dep = P - v[2];
          out[c][n] = [Math.round(v[0] * P / dep), Math.round(v[1] * P / dep), +(P / dep).toFixed(2)];
        }
      }
      return out;
    }
  };

  if ("IntersectionObserver" in window) {
    new IntersectionObserver(function (es) {
      visible = es[es.length - 1].isIntersecting;
      if (visible && on3d && motionOn) api.jump();
      kick();
    }, { rootMargin: "50px 0px" }).observe(root);
  } else { visible = true; }
  document.addEventListener("visibilitychange", kick);
  // The page's Pause motion switch is for motion that runs by itself. This scene moves only when the
  // visitor scrolls, so it keeps following the scroll position whatever that switch says.
  var rz = 0;
  window.addEventListener("resize", function () {
    if (rz) return;
    rz = requestAnimationFrame(function () {
      rz = 0;
      if (!on3d) return;
      layout();
      if (motionOn) api.jump(); else render(cur);
    });
  });
  if (reduceMq.addEventListener) reduceMq.addEventListener("change", decide);
  else if (reduceMq.addListener) reduceMq.addListener(decide);
  decide();
})();
