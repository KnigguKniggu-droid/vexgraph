/* vx-globe: the Vexgraph dependency graph of OWASP NodeGoat drawn as a slowly turning globe.
   Needs vx-globe-data.js (window.VX_GLOBE) loaded first. Plain WebGL 1, no dependencies. */
(function () {
  "use strict";
  var D = window.VX_GLOBE;
  if (!D) return;

  var INK = [34 / 255, 16 / 255, 16 / 255];
  var CRIMSON = [212 / 255, 22 / 255, 58 / 255];
  var LIME = [198 / 255, 228 / 255, 0];
  var RULE = [202 / 255, 198 / 255, 199 / 255];
  var SURFACE = [235 / 255, 236 / 255, 238 / 255];
  var GA = Math.PI * (3 - Math.sqrt(5));
  var PERSP = 0.22;          // weak perspective (1 / camera distance)
  var FILL = 0.78;           // sphere radius as a share of the half square
  var CYCLE = 5.2;           // seconds per chain pulse
  var LABEL_SIDE = ["t", "l", "b", "r"]; // project, express, qs, advisory
  var instances = [];
  var userPaused = false, motionOn = true, optedIn = false;
  var reduceMQ = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

  /* ---------- geometry (model space, unit sphere, y = pole) ---------- */
  function fib(i) {
    var y = 1 - (2 * (i + 0.5)) / D.n, r = Math.sqrt(1 - y * y), t = i * GA;
    return [r * Math.cos(t), y, r * Math.sin(t)];
  }
  function arcPoints(a, b, liftMul) {
    var d = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
    var om = Math.acos(d), so = Math.sin(om);
    var n = Math.max(4, Math.min(28, Math.ceil(om / 0.06)));
    var h = (0.02 + 0.1 * om / Math.PI) * liftMul, pts = [];
    pts.om = om;
    for (var i = 0; i <= n; i++) {
      var t = i / n, wa, wb;
      if (so < 1e-4) { wa = 1 - t; wb = t; } else { wa = Math.sin((1 - t) * om) / so; wb = Math.sin(t * om) / so; }
      var x = a[0] * wa + b[0] * wb, y = a[1] * wa + b[1] * wb, z = a[2] * wa + b[2] * wb;
      var l = Math.sqrt(x * x + y * y + z * z) || 1, r = (1 + h * Math.sin(Math.PI * t)) / l;
      pts.push([x * r, y * r, z * r]);
    }
    return pts;
  }
  // ribbon vertices: A(3) B(3) side end s
  function pushRibbon(out, pts, s0, s1) {
    var n = pts.length - 1;
    for (var i = 0; i < n; i++) {
      var a = pts[i], b = pts[i + 1], sa = s0 + (s1 - s0) * i / n, sb = s0 + (s1 - s0) * (i + 1) / n;
      var v = [[-1, 0, sa], [1, 0, sa], [-1, 1, sb], [1, 0, sa], [1, 1, sb], [-1, 1, sb]];
      for (var j = 0; j < 6; j++) out.push(a[0], a[1], a[2], b[0], b[1], b[2], v[j][0], v[j][1], v[j][2]);
    }
  }

  /* ---------- shaders ---------- */
  var PROJ =
    "uniform mat3 uRot; uniform vec2 uScale; uniform float uPersp;" +
    "vec3 proj(vec3 p){ vec3 q = uRot * p; return vec3(q.xy * uScale / (1.0 - q.z * uPersp), q.z); }" +
    "float depthA(float z, float back){ return mix(back, 1.0, smoothstep(-0.12, 0.4, z)); }";
  var RIBBON_VS =
    "precision highp float; attribute vec3 aA; attribute vec3 aB; attribute vec3 aV;" +
    "uniform vec2 uRes; uniform float uWidth; uniform float uExt; uniform float uBack; varying float vA; varying float vS;" + PROJ +
    "void main(){ vec3 pa = proj(aA); vec3 pb = proj(aB);" +
    " vec2 d = (pb.xy - pa.xy) * uRes; float l = length(d); d = l > 1e-5 ? d / l : vec2(1.0, 0.0);" +
    " vec2 nrm = vec2(-d.y, d.x) * aV.x * uWidth / uRes;" +
    " vec3 p = aV.y > 0.5 ? pb : pa; vA = depthA(p.z, uBack); vS = aV.z;" +
    " gl_Position = vec4(p.xy + nrm + d * (aV.y * 2.0 - 1.0) * uExt / uRes, 0.0, 1.0); }";
  var RIBBON_FS =
    "precision mediump float; uniform vec3 uColor; uniform float uAlpha; uniform float uHead; uniform float uTail;" +
    "varying float vA; varying float vS;" +
    "void main(){ float w = vS >= 50.0 ? vS - 100.0 : (1.0 - smoothstep(uHead - 0.01, uHead + 0.01, vS)) * smoothstep(uTail - 0.01, uTail + 0.01, vS);" +
    " float a = uAlpha * vA * w; if (a < 0.003) discard;" +
    " gl_FragColor = vec4(uColor * a, a); }";
  var POINT_VS =
    "precision highp float; attribute vec3 aP; attribute vec2 aK;" +
    "uniform vec2 uRes; uniform float uDpr; uniform float uBack; varying float vA; varying float vK; varying float vSize;" + PROJ +
    "void main(){ vec3 p = proj(aP); vA = depthA(p.z, uBack); vK = aK.x;" +
    " vSize = aK.y * uDpr * (1.0 + 0.25 * p.z); gl_PointSize = vSize; gl_Position = vec4(p.xy, 0.0, 1.0); }";
  // kinds: 0 release dot, 1 advisory ring, 2 reachable advisory, 3 file square, 4 chain node, 5 pulse ring
  var POINT_FS =
    "precision mediump float; uniform vec3 uInk; uniform vec3 uCrimson; uniform vec3 uLime; uniform float uAlpha; uniform float uPxr;" +
    "varying float vA; varying float vK; varying float vSize;" +
    "void main(){ vec2 c = gl_PointCoord * 2.0 - 1.0; float r = length(c); float aa = 2.0 / vSize;" +
    " float disc = 1.0 - smoothstep(1.0 - aa, 1.0, r); vec3 col = uInk; float a = disc;" +
    " if (vK < 0.5) { a *= 0.8; }" +
    " else if (vK < 1.5) { float w = 1.3 * uPxr * 2.0 / vSize; a *= smoothstep(1.0 - w - aa, 1.0 - w, r) * 0.62; }" +
    " else if (vK < 2.5) { col = uCrimson; a *= 0.95; }" +
    " else if (vK < 3.5) { a = (1.0 - smoothstep(0.78 - aa, 0.78, max(abs(c.x), abs(c.y)))) * 0.85; }" +
    " else if (vK < 4.5) { col = uLime; a = 1.0 - smoothstep(0.34, 0.42, r) * 0.72 - smoothstep(0.42, 1.0, r) * 0.28; }" +
    " else { float w = 1.4 * uPxr * 2.0 / vSize; col = uLime; a *= smoothstep(1.0 - w - aa, 1.0 - w, r) * (1.0 - smoothstep(1.0 - aa, 1.0, r) * 0.0); }" +
    " a *= vA * uAlpha; if (a < 0.003) discard; gl_FragColor = vec4(col * a, a); }";
  var DISC_VS =
    "attribute vec2 aQ; uniform vec2 uR; varying vec2 vQ; void main(){ vQ = aQ; gl_Position = vec4(aQ * uR * 1.02, 0.0, 1.0); }";
  var DISC_FS =
    "precision mediump float; varying vec2 vQ; uniform vec3 uFill; uniform vec3 uRim; uniform float uPx;" +
    "void main(){ float r = length(vQ) * 1.02; float inside = 1.0 - smoothstep(1.0 - uPx, 1.0, r);" +
    " float rim = (1.0 - smoothstep(0.0, uPx * 1.2, abs(r - 1.0 + uPx * 0.6)));" +
    " vec3 col = mix(uFill, uRim, rim); float a = max(inside * 0.6, rim); if (a < 0.003) discard;" +
    " gl_FragColor = vec4(col * a, a); }";

  function compile(gl, vs, fs) {
    function sh(type, src) {
      var s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS) && !gl.isContextLost()) throw new Error(gl.getShaderInfoLog(s));
      return s;
    }
    var p = gl.createProgram();
    gl.attachShader(p, sh(gl.VERTEX_SHADER, vs)); gl.attachShader(p, sh(gl.FRAGMENT_SHADER, fs)); gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS) && !gl.isContextLost()) throw new Error(gl.getProgramInfoLog(p));
    var u = {}, n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS), i;
    for (i = 0; i < n; i++) { var nm = gl.getActiveUniform(p, i).name; u[nm] = gl.getUniformLocation(p, nm); }
    var at = {}; n = gl.getProgramParameter(p, gl.ACTIVE_ATTRIBUTES);
    for (i = 0; i < n; i++) { var an = gl.getActiveAttrib(p, i).name; at[an] = gl.getAttribLocation(p, an); }
    return { p: p, u: u, a: at };
  }
  function buffer(gl, arr) {
    var b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(arr), gl.STATIC_DRAW);
    return { b: b, n: arr.length };
  }

  /* ---------- one globe ---------- */
  function Globe(el) {
    this.el = el;
    this.poster = el.querySelector(".vx-globe__poster");
    this.visible = true;
    this.T = 0; this.dragYaw = 0; this.vel = 0; this.dragging = false;
    this.raf = 0; this.last = 0;
    var w = window.innerWidth || 1200;
    var liteOpt = el.getAttribute("data-vx-lite");
    this.lite = liteOpt === "on" || (liteOpt !== "off" && w < 700);
    this.turn = parseFloat(el.getAttribute("data-vx-turn")) || 90;
    this.showLabels = el.getAttribute("data-vx-labels") !== "off";
  }
  Globe.prototype.build = function () {
    var el = this.el, self = this;
    var canvas = document.createElement("canvas");
    canvas.className = "vx-globe__canvas";
    canvas.setAttribute("aria-hidden", "true");
    var gl = null;
    try {
      gl = canvas.getContext("webgl", { alpha: true, premultipliedAlpha: true, antialias: true, depth: false, stencil: false, preserveDrawingBuffer: false, powerPreference: "low-power" });
    } catch (e) { gl = null; }
    if (!gl) return false;
    this.canvas = canvas; this.gl = gl;

    var keep = null, i;
    if (this.lite) { keep = {}; for (i = 0; i < D.lite.length; i++) keep[D.lite[i]] = 1; }
    var P = []; for (i = 0; i < D.n; i++) P.push(fib(i));
    this.P = P;
    var chainSet = {}; D.c.forEach(function (x) { chainSet[x] = 1; });

    // edges (skip chain hops, drawn separately)
    var hop = {}; for (i = 1; i < D.c.length; i++) { hop[D.c[i - 1] + "," + D.c[i]] = 1; hop[D.c[i] + "," + D.c[i - 1]] = 1; }
    var rib = [];
    for (i = 0; i < D.e.length; i += 2) {
      var a = D.e[i], b = D.e[i + 1];
      if (keep && !(keep[a] && keep[b])) continue;
      if (hop[a + "," + b]) continue;
      var ar = arcPoints(P[a], P[b], 1), wt = 100 + 1 - 0.72 * Math.min(1, Math.max(0, (ar.om - 0.3) / 0.9));
      pushRibbon(rib, ar, wt, wt);
    }
    // points
    var pts = [];
    for (i = 0; i < D.n; i++) {
      if (keep && !keep[i]) continue;
      if (chainSet[i]) continue;
      var k = D.k[i], kind, size;
      if (k === 2) { if (D.r[i] === 1) { kind = 2; size = 5.2; } else { kind = 1; size = 5; } }
      else if (k === 3) { kind = 3; size = 5; }
      else { kind = 0; size = 3.6; }
      pts.push(P[i][0], P[i][1], P[i][2], kind, size);
    }
    // chain
    var chainRib = [], chainArcs = [];
    for (i = 1; i < D.c.length; i++) {
      var ap = arcPoints(P[D.c[i - 1]], P[D.c[i]], 1.4);
      chainArcs.push(ap); pushRibbon(chainRib, ap, i - 1, i);
    }
    this.chainArcs = chainArcs;

    this.progR = compile(gl, RIBBON_VS, RIBBON_FS);
    this.progP = compile(gl, POINT_VS, POINT_FS);
    this.progD = compile(gl, DISC_VS, DISC_FS);
    this.bufR = buffer(gl, rib);
    this.bufC = buffer(gl, chainRib);
    this.bufP = buffer(gl, pts);
    this.bufQ = buffer(gl, [-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]);
    this.dynP = gl.createBuffer();

    // yaw that brings the chain to front, then a little left so it travels across
    var m = [0, 0, 0];
    D.c.forEach(function (x) { m[0] += P[x][0]; m[2] += P[x][2]; });
    this.yaw0 = Math.atan2(-m[0], m[2]) - 0.42;
    this.tilt = (D.tilt || 24) * Math.PI / 180;

    canvas.addEventListener("webglcontextlost", function (e) { e.preventDefault(); self.lost = true; self.stop(); el.classList.remove("vx-globe--live"); });
    canvas.addEventListener("webglcontextrestored", function () { /* keep the poster; a reload rebuilds */ });
    el.appendChild(canvas);

    if (this.showLabels) {
      var box = document.createElement("div");
      box.className = "vx-globe__labels"; box.setAttribute("aria-hidden", "true");
      this.labels = D.labels.map(function (t, j) {
        var s = document.createElement("span");
        s.className = "vx-globe__label" + (j === D.labels.length - 1 ? " vx-globe__label--adv" : "") + (j === 0 ? " vx-globe__label--root" : "");
        s.textContent = t;
        if (j === D.labels.length - 1 && D.adv) {
          var sub = document.createElement("small"); sub.textContent = D.adv.severity + " · " + D.adv.reach; s.appendChild(sub);
        }
        box.appendChild(s); return s;
      });
      el.appendChild(box);
      if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { self.lsz = null; self.drawIfStatic(); });
    }
    this.bindPointer();
    this.resize();
    if (window.ResizeObserver) { new ResizeObserver(function () { self.resize(); self.drawIfStatic(); }).observe(el); }
    else window.addEventListener("resize", function () { self.resize(); self.drawIfStatic(); });
    if (window.IntersectionObserver) {
      new IntersectionObserver(function (es) { self.visible = es[es.length - 1].isIntersecting; update(); }, { rootMargin: "64px" }).observe(el);
    }
    return true;
  };
  Globe.prototype.resize = function () {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var r = this.el.getBoundingClientRect();
    var w = Math.max(1, Math.round(r.width * dpr)), h = Math.max(1, Math.round(r.height * dpr));
    if (this.canvas.width !== w || this.canvas.height !== h) { this.canvas.width = w; this.canvas.height = h; }
    this.dpr = dpr; this.cssW = r.width; this.cssH = r.height;
    this.elLeft = r.left; this.lsz = null; this.vw = document.documentElement.clientWidth || window.innerWidth;
  };
  function rotMat(yaw, tilt) {
    var cy = Math.cos(yaw), sy = Math.sin(yaw), ct = Math.cos(tilt), st = Math.sin(tilt);
    // Ry: x' = x cy + z sy ; z' = -x sy + z cy.  Rx(tilt): y'' = y ct - z' st ; z'' = y st + z' ct
    // rows of M
    var r0 = [cy, 0, sy];
    var r1 = [st * sy, ct, -st * cy];
    var r2 = [-ct * sy, st, ct * cy];
    return [r0[0], r1[0], r2[0], r0[1], r1[1], r2[1], r0[2], r1[2], r2[2]]; // column-major
  }
  Globe.prototype.pulse = function () {
    var S = { head: 3, tail: -1, lit: 1, ring: -1, p: -1 };
    if (this.staticMode) return S;
    var u = this.T % CYCLE;
    if (u < 1.4) return S;
    if (u < 2.0) { var w = (u - 1.4) / 0.6; S.tail = 3.02 * w * w * (3 - 2 * w); return S; }
    if (u < 4.3) {
      var q = (u - 2.0) / 2.3 * 3, h = Math.floor(q), f = q - h; f = f * f * (3 - 2 * f);
      S.head = h + f; S.p = h + f; return S;
    }
    S.ring = (u - 4.3) / 0.9; return S;
  };
  Globe.prototype.draw = function () {
    var gl = this.gl; if (!gl || this.lost) return;
    var W = this.canvas.width, H = this.canvas.height, dpr = this.dpr;
    var mn = Math.min(W, H), sx = FILL * mn / W, sy = FILL * mn / H;
    var yaw = this.yaw0 + this.T * 2 * Math.PI / this.turn + this.dragYaw;
    var M = rotMat(yaw, this.tilt), st = this.pulse();
    var k = Math.max(0.72, Math.min(1, Math.min(this.cssW, this.cssH) / 1000)); // thinner chain on small globes
    gl.viewport(0, 0, W, H);
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    var res = [W / 2, H / 2];

    // body
    var pd = this.progD; gl.useProgram(pd.p);
    var rad = 1 / Math.sqrt(1 - PERSP * PERSP);
    gl.uniform2f(pd.u.uR, sx * rad, sy * rad);
    gl.uniform3fv(pd.u.uFill, SURFACE); gl.uniform3fv(pd.u.uRim, RULE);
    gl.uniform1f(pd.u.uPx, 1.4 * dpr / (FILL * rad * mn / 2));
    this.attrs(pd, this.bufQ, [["aQ", 2]], 2); gl.drawArrays(gl.TRIANGLES, 0, 6);

    // graph arcs
    var pr = this.progR; gl.useProgram(pr.p);
    gl.uniformMatrix3fv(pr.u.uRot, false, M); gl.uniform2f(pr.u.uScale, sx, sy); gl.uniform1f(pr.u.uPersp, PERSP);
    gl.uniform2f(pr.u.uRes, res[0], res[1]);
    var RA = [["aA", 3], ["aB", 3], ["aV", 3]];
    this.attrs(pr, this.bufR, RA, 9);
    gl.uniform1f(pr.u.uWidth, 1.1 * dpr); gl.uniform1f(pr.u.uBack, 0.05); gl.uniform1f(pr.u.uExt, 0);
    gl.uniform3fv(pr.u.uColor, CRIMSON); gl.uniform1f(pr.u.uAlpha, 0.34); gl.uniform1f(pr.u.uHead, 99); gl.uniform1f(pr.u.uTail, -1);
    gl.drawArrays(gl.TRIANGLES, 0, this.bufR.n / 9);

    // graph nodes
    var pp = this.progP; gl.useProgram(pp.p);
    gl.uniformMatrix3fv(pp.u.uRot, false, M); gl.uniform2f(pp.u.uScale, sx, sy); gl.uniform1f(pp.u.uPersp, PERSP);
    gl.uniform2f(pp.u.uRes, res[0], res[1]); gl.uniform1f(pp.u.uDpr, dpr * (this.lite ? 1.1 : 1)); gl.uniform1f(pp.u.uBack, 0.1);
    gl.uniform3fv(pp.u.uInk, INK); gl.uniform3fv(pp.u.uCrimson, CRIMSON); gl.uniform3fv(pp.u.uLime, LIME); gl.uniform1f(pp.u.uAlpha, 1); gl.uniform1f(pp.u.uPxr, dpr);
    this.attrs(pp, this.bufP, [["aP", 3], ["aK", 2]], 5);
    gl.drawArrays(gl.POINTS, 0, this.bufP.n / 5);

    // chain arcs as neon: a thin lime core with a soft lime glow around it, no outline
    gl.useProgram(pr.p); this.attrs(pr, this.bufC, RA, 9);
    var nC = this.bufC.n / 9;
    gl.uniform1f(pr.u.uBack, 0.14); gl.uniform1f(pr.u.uExt, 0.8 * dpr);
    gl.uniform3fv(pr.u.uColor, LIME); gl.uniform1f(pr.u.uHead, 99); gl.uniform1f(pr.u.uTail, -1);
    gl.uniform1f(pr.u.uAlpha, 0.55); gl.uniform1f(pr.u.uWidth, 1.2 * dpr); gl.drawArrays(gl.TRIANGLES, 0, nC);
    if (st.lit > 0 && st.tail < 3) {
      gl.uniform1f(pr.u.uHead, st.head); gl.uniform1f(pr.u.uTail, st.tail);
      gl.uniform1f(pr.u.uAlpha, 0.12 * st.lit); gl.uniform1f(pr.u.uWidth, 9 * k * dpr); gl.drawArrays(gl.TRIANGLES, 0, nC);
      gl.uniform1f(pr.u.uAlpha, 0.26 * st.lit); gl.uniform1f(pr.u.uWidth, 4.8 * k * dpr); gl.drawArrays(gl.TRIANGLES, 0, nC);
      gl.uniform1f(pr.u.uAlpha, st.lit); gl.uniform1f(pr.u.uWidth, 1.9 * k * dpr); gl.drawArrays(gl.TRIANGLES, 0, nC);
    }

    // chain nodes, travelling head, arrival ring
    var dyn = [], c = D.c, P = this.P, i;
    for (i = 0; i < c.length; i++) {
      var bump = st.p >= 0 ? 1 + 0.45 * Math.exp(-Math.pow(st.p - i, 2) / 0.02) : 1;
      dyn.push(P[c[i]][0], P[c[i]][1], P[c[i]][2], 4, (i === 0 ? 24 : 19) * k * bump);
    }
    if (st.p >= 0 && st.p < 3) {
      var h = Math.min(2, Math.floor(st.p)), arc = this.chainArcs[h], f = (st.p - h) * (arc.length - 1);
      var j = Math.min(arc.length - 2, Math.floor(f)), g = f - j, a = arc[j], b = arc[j + 1];
      dyn.push(a[0] + (b[0] - a[0]) * g, a[1] + (b[1] - a[1]) * g, a[2] + (b[2] - a[2]) * g, 4, 14 * k);
    }
    var ringA = 0;
    if (st.ring >= 0) {
      var e = P[c[c.length - 1]]; ringA = 1 - st.ring;
      dyn.push(e[0], e[1], e[2], 5, 12 + 34 * Math.sqrt(st.ring));
    }
    gl.useProgram(pp.p);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.dynP); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(dyn), gl.DYNAMIC_DRAW);
    this.attrs(pp, { b: this.dynP }, [["aP", 3], ["aK", 2]], 5);
    gl.uniform1f(pp.u.uDpr, dpr); gl.uniform1f(pp.u.uBack, 0.14);
    var nd = dyn.length / 5;
    if (ringA > 0) { gl.uniform1f(pp.u.uAlpha, ringA * 0.9); gl.drawArrays(gl.POINTS, nd - 1, 1); nd -= 1; }
    gl.uniform1f(pp.u.uAlpha, 1); gl.drawArrays(gl.POINTS, 0, nd);

    if (this.labels) this.placeLabels(M, sx, sy);
    if (!this.shown) { this.shown = true; this.el.classList.add("vx-globe--live"); }
  };
  Globe.prototype.attrs = function (prog, buf, spec, stride) {
    var gl = this.gl, off = 0;
    gl.bindBuffer(gl.ARRAY_BUFFER, buf.b);
    for (var i = 0; i < 8; i++) gl.disableVertexAttribArray(i);
    for (i = 0; i < spec.length; i++) {
      var loc = prog.a[spec[i][0]];
      if (loc !== undefined && loc >= 0) { gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, spec[i][1], gl.FLOAT, false, stride * 4, off * 4); }
      off += spec[i][1];
    }
  };
  Globe.prototype.placeLabels = function (M, sx, sy) {
    var W = this.cssW, H = this.cssH, c = D.c, self = this;
    if (!this.lsz) this.lsz = this.labels.map(function (L) { return [L.offsetWidth, L.offsetHeight]; });
    for (var i = 0; i < c.length; i++) {
      var p = this.P[c[i]];
      var x = M[0] * p[0] + M[3] * p[1] + M[6] * p[2];
      var y = M[1] * p[0] + M[4] * p[1] + M[7] * p[2];
      var z = M[2] * p[0] + M[5] * p[1] + M[8] * p[2];
      var w = 1 - z * PERSP, nx = x * sx / w, ny = y * sy / w;
      var px = (nx * 0.5 + 0.5) * W, py = (0.5 - ny * 0.5) * H;
      var o = Math.max(0, Math.min(1, (z - 0.12) / 0.25));
      var s = this.labels[i].style;
      s.opacity = o.toFixed(3);
      var lw = self.lsz[i][0], lh = self.lsz[i][1], side = LABEL_SIDE[i] || "r";
      var tx = side === "l" ? px - 14 - lw : side === "r" ? px + 14 : px - lw / 2;
      var ty = side === "t" ? py - 14 - lh : side === "b" ? py + 14 : py - lh / 2;
      // keep labels inside the viewport even when the element is wider than it
      var minX = 6 - this.elLeft, maxX = this.vw - 6 - this.elLeft - lw;
      if (tx > maxX || tx < minX) { // no room on the preferred side: sit above the node instead
        tx = Math.max(minX, Math.min(maxX, px - lw / 2));
        if (side === "l" || side === "r") ty = py - 14 - lh;
      }
      s.transform = "translate(" + tx.toFixed(1) + "px," + ty.toFixed(1) + "px)";
    }
  };

  /* ---------- run state ---------- */
  Globe.prototype.shouldRun = function () {
    return !!this.gl && !this.lost && !this.staticMode && this.visible && !document.hidden;
  };
  Globe.prototype.start = function () {
    if (this.raf) return;
    var self = this; this.last = 0;
    var loop = function (now) {
      self.raf = 0;
      if (!self.shouldRun()) return;
      var dt = self.last ? Math.min(0.05, (now - self.last) / 1000) : 0; self.last = now;
      self.T += dt;
      if (!self.dragging && self.vel) {
        self.dragYaw += self.vel * dt; self.vel *= Math.exp(-dt * 2.6);
        if (Math.abs(self.vel) < 0.002) self.vel = 0;
      }
      self.draw();
      self.raf = requestAnimationFrame(loop);
    };
    this.raf = requestAnimationFrame(loop);
  };
  Globe.prototype.stop = function () { if (this.raf) cancelAnimationFrame(this.raf); this.raf = 0; };
  Globe.prototype.drawIfStatic = function () { if (this.gl && !this.raf) this.draw(); };
  Globe.prototype.bindPointer = function () {
    var self = this, el = this.el, id = null, lx = 0, lt = 0;
    el.addEventListener("pointerdown", function (e) {
      if (e.button > 0 || !self.gl || self.lost) return;
      id = e.pointerId; lx = e.clientX; lt = performance.now(); self.dragging = true; self.vel = 0;
      try { el.setPointerCapture(id); } catch (err) { /* ignore */ }
      el.classList.add("vx-globe--drag");
    });
    el.addEventListener("pointermove", function (e) {
      if (!self.dragging || e.pointerId !== id) return;
      var now = performance.now(), dx = e.clientX - lx, R = Math.max(80, FILL * Math.min(self.cssW, self.cssH) / 2);
      var d = dx / R; self.dragYaw += d;
      var dt = Math.max(1, now - lt) / 1000; self.vel = self.vel * 0.6 + (d / dt) * 0.4;
      lx = e.clientX; lt = now;
      if (!self.raf) self.draw();
    });
    function end(e) {
      if (!self.dragging || (e && e.pointerId !== id)) return;
      self.dragging = false; id = null; el.classList.remove("vx-globe--drag");
      if (performance.now() - lt > 90 || !self.shouldRun()) self.vel = 0;
      self.vel = Math.max(-3, Math.min(3, self.vel));
    }
    el.addEventListener("pointerup", end);
    el.addEventListener("pointercancel", end);
    el.addEventListener("lostpointercapture", end);
  };

  function update() {
    var reduced = !!(reduceMQ && reduceMQ.matches);
    for (var i = 0; i < instances.length; i++) {
      var g = instances[i];
      var wasStatic = g.staticMode;
      g.staticMode = (reduced && !optedIn) || userPaused || !motionOn;
      if (g.staticMode !== wasStatic && g.gl && !g.raf) g.draw();
      if (g.shouldRun()) g.start(); else g.stop();
    }
  }

  function boot() {
    var els = document.querySelectorAll("[data-vx-globe]");
    for (var i = 0; i < els.length; i++) {
      if (els[i].vxGlobeReady) continue;
      els[i].vxGlobeReady = true;
      var g = new Globe(els[i]);
      var ok = false;
      try { ok = g.build(); } catch (err) { ok = false; if (g.canvas && g.canvas.parentNode) g.canvas.parentNode.removeChild(g.canvas); g.gl = null; }
      if (!ok) continue;
      instances.push(g);
      g.staticMode = true; // until update() decides
      g.draw();
    }
    update();
  }

  window.addEventListener("vx:motion", function (e) {
    var d = (e && e.detail) || {};
    motionOn = d.on !== false;
    // a press of Play under reduced motion is the visitor opting in, so the globe turns with the bands
    optedIn = motionOn && (optedIn || d.user === true);
    update();
  });
  document.addEventListener("visibilitychange", update);
  if (reduceMQ) { if (reduceMQ.addEventListener) reduceMQ.addEventListener("change", update); else if (reduceMQ.addListener) reduceMQ.addListener(update); }

  window.vxGlobe = {
    pause: function () { userPaused = true; update(); },
    play: function () { userPaused = false; update(); },
    get running() { for (var i = 0; i < instances.length; i++) if (instances[i].raf) return true; return false; }
  };

  function later() {
    if (window.requestIdleCallback) window.requestIdleCallback(boot, { timeout: 1200 });
    else setTimeout(boot, 200);
  }
  if (document.readyState === "complete") later();
  else window.addEventListener("load", later);
})();
