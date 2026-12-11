// Ember sea: a field of glowing particles rolling under the risk graph.
// Adapted from the "Flow Wave" scene structure (getlayers.ai, free licence): a flat sheet of
// points displaced by two octaves of 3D simplex noise, soft points coloured by height,
// streamed toward the camera, parted by the cursor, faded in on load. Recoloured to Vexgraph's
// mute and crimson on the light ground, written in plain WebGL (no three.js), and tied to the graph: when a query,
// a simulation or the agent lights nodes, a shockwave runs through the sea and the swell rises.
(() => {
  const stage = document.querySelector(".canvas");
  if (!stage) return;
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const cvs = document.createElement("canvas");
  cvs.id = "sea"; cvs.setAttribute("aria-hidden", "true");
  stage.prepend(cvs);
  const gl = cvs.getContext("webgl", { alpha: true, antialias: false, powerPreference: "low-power" });
  if (!gl) { cvs.remove(); return; }

  // Fixed parameters (the Flow Wave constants, retuned for a dark stage that must stay readable).
  const K = {
    colorLow: [0.48, 0.39, 0.39], colorHigh: [0.83, 0.09, 0.23], colorCrest: [0.13, 0.06, 0.06],
    opacity: 0.32, pointSize: 6.5, brightness: 1.0, waveHeight: 3.0, flow: 1.0, scale: 0.275,
    cam: [0, 4.6, 16], look: [0, 2.2, 0], fov: 45, parallax: 1.2, pointerRadius: 6.0, pointerStrength: 0.9,
  };

  const VS = `
precision highp float;
attribute vec2 aPos; attribute float aRnd;
uniform mat4 uProj, uView;
uniform float uTime, uStream, uWave, uScale, uSize, uDpr, uAct, uRepelR, uRepelS, uRipple, uRippleR, uHeat;
uniform vec3 uCursor, uColLow, uColHigh, uColCrest;
varying vec3 vColor; varying float vFade;
vec4 permute(vec4 x){return mod(((x*34.0)+1.0)*x, 289.0);}
vec4 taylorInvSqrt(vec4 r){return 1.79284291400159 - 0.85373472095314 * r;}
float snoise(vec3 v){
  const vec2 C = vec2(1.0/6.0, 1.0/3.0); const vec4 D = vec4(0.0, 0.5, 1.0, 2.0);
  vec3 i = floor(v + dot(v, C.yyy)); vec3 x0 = v - i + dot(i, C.xxx);
  vec3 g = step(x0.yzx, x0.xyz); vec3 l = 1.0 - g;
  vec3 i1 = min(g.xyz, l.zxy); vec3 i2 = max(g.xyz, l.zxy);
  vec3 x1 = x0 - i1 + C.xxx; vec3 x2 = x0 - i2 + 2.0 * C.xxx; vec3 x3 = x0 - 1.0 + 3.0 * C.xxx;
  i = mod(i, 289.0);
  vec4 p = permute(permute(permute(i.z + vec4(0.0, i1.z, i2.z, 1.0)) + i.y + vec4(0.0, i1.y, i2.y, 1.0)) + i.x + vec4(0.0, i1.x, i2.x, 1.0));
  float n_ = 1.0/7.0; vec3 ns = n_ * D.wyz - D.xzx;
  vec4 j = p - 49.0 * floor(p * ns.z * ns.z);
  vec4 x_ = floor(j * ns.z); vec4 y_ = floor(j - 7.0 * x_);
  vec4 x = x_ * ns.x + ns.yyyy; vec4 y = y_ * ns.x + ns.yyyy; vec4 h = 1.0 - abs(x) - abs(y);
  vec4 b0 = vec4(x.xy, y.xy); vec4 b1 = vec4(x.zw, y.zw);
  vec4 s0 = floor(b0) * 2.0 + 1.0; vec4 s1 = floor(b1) * 2.0 + 1.0; vec4 sh = -step(h, vec4(0.0));
  vec4 a0 = b0.xzyw + s0.xzyw * sh.xxyy; vec4 a1 = b1.xzyw + s1.xzyw * sh.zzww;
  vec3 p0 = vec3(a0.xy, h.x); vec3 p1 = vec3(a0.zw, h.y); vec3 p2 = vec3(a1.xy, h.z); vec3 p3 = vec3(a1.zw, h.w);
  vec4 norm = taylorInvSqrt(vec4(dot(p0,p0), dot(p1,p1), dot(p2,p2), dot(p3,p3)));
  p0 *= norm.x; p1 *= norm.y; p2 *= norm.z; p3 *= norm.w;
  vec4 m = max(0.5 - vec4(dot(x0,x0), dot(x1,x1), dot(x2,x2), dot(x3,x3)), 0.0); m = m * m;
  return 42.0 * dot(m*m, vec4(dot(p0,x0), dot(p1,x1), dot(p2,x2), dot(p3,x3)));
}
void main(){
  vec3 wp = vec3(aPos.x, 0.0, aPos.y);
  float zc = wp.z + uStream;
  float wn = snoise(vec3(wp.x * 0.08, zc * 0.08, uTime * 0.15)) * 2.0;
  wn += snoise(vec3(wp.x * 0.16, zc * 0.16, uTime * 0.3)) * 0.8;
  float h = wn * uWave;
  vec3 pos = wp * uScale;
  // shockwave ring from the middle of the stage, sent when a query lights the graph
  float d = length(pos.xz - vec2(0.0, -2.0));
  float ring = exp(-pow(d - uRippleR, 2.0) * 0.35) * uRipple;
  pos.y = h * uScale + ring * 1.4;
  vec3 toP = pos - uCursor;
  float fall = smoothstep(uRepelR, 0.0, length(toP));
  pos += normalize(toP + vec3(0.0001)) * fall * uRepelS * uAct;
  vec4 mv = uView * vec4(pos, 1.0);
  float lift = smoothstep(-3.0, 4.5, h + aRnd * 1.5);
  vec3 col = mix(uColLow, uColHigh, lift);
  col = mix(col, uColCrest, clamp(ring * 1.4 + fall * uAct * 0.6, 0.0, 1.0));
  vColor = mix(col, uColCrest, clamp(uHeat * 0.35, 0.0, 1.0));
  // fade with depth and toward the sheet's sides, like the scene's fog
  vFade = (1.0 - smoothstep(14.0, 30.0, -mv.z)) * (1.0 - smoothstep(9.0, 15.0, abs(pos.x))) * smoothstep(0.5, 3.0, -mv.z);
  gl_PointSize = max(uSize * (10.0 / -mv.z) * (0.7 + aRnd * 0.6) * (1.0 + ring), 1.2) * uDpr;
  gl_Position = uProj * mv;
}`;
  const FS = `
precision mediump float;
uniform float uOpacity, uBrightness, uAppear;
varying vec3 vColor; varying float vFade;
void main(){
  vec2 xy = gl_PointCoord - 0.5; float ll = length(xy);
  if (ll > 0.5) discard;
  float a = smoothstep(0.5, 0.1, ll);
  float al = vFade * a * uOpacity * uAppear * uBrightness;
  gl_FragColor = vec4(vColor * al, al);
}`;

  const sh = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s)); return s; };
  let prog;
  try {
    prog = gl.createProgram();
    gl.attachShader(prog, sh(gl.VERTEX_SHADER, VS)); gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, FS));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog));
  } catch (e) { console.warn("sea disabled:", e.message); cvs.remove(); return; }
  gl.useProgram(prog);

  // The sheet: a jittered grid, denser on big screens. Coordinates are in unscaled noise space.
  const small = Math.min(window.innerWidth, window.innerHeight) < 700;
  const NX = small ? 150 : 240, NZ = small ? 110 : 190;
  const data = new Float32Array(NX * NZ * 3);
  let k = 0;
  for (let iz = 0; iz < NZ; iz++) for (let ix = 0; ix < NX; ix++) {
    const r = Math.random();
    data[k++] = -56 + (ix + (Math.random() - 0.5) * 0.6) * (112 / NX);
    data[k++] = -110 + (iz + (Math.random() - 0.5) * 0.6) * (168 / NZ);
    data[k++] = r;
  }
  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);
  const aPos = gl.getAttribLocation(prog, "aPos"), aRnd = gl.getAttribLocation(prog, "aRnd");
  gl.enableVertexAttribArray(aPos); gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 12, 0);
  gl.enableVertexAttribArray(aRnd); gl.vertexAttribPointer(aRnd, 1, gl.FLOAT, false, 12, 8);
  const U = {};
  for (const n of ["uProj", "uView", "uTime", "uStream", "uWave", "uScale", "uSize", "uDpr", "uAct", "uRepelR", "uRepelS", "uRipple", "uRippleR", "uHeat", "uCursor", "uColLow", "uColHigh", "uColCrest", "uOpacity", "uBrightness", "uAppear"]) U[n] = gl.getUniformLocation(prog, n);
  gl.uniform1f(U.uScale, K.scale); gl.uniform1f(U.uSize, K.pointSize);
  gl.uniform1f(U.uRepelR, K.pointerRadius); gl.uniform1f(U.uRepelS, K.pointerStrength);
  gl.uniform3fv(U.uColLow, K.colorLow); gl.uniform3fv(U.uColHigh, K.colorHigh); gl.uniform3fv(U.uColCrest, K.colorCrest);
  gl.uniform1f(U.uOpacity, K.opacity);
  gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);  // normal (premultiplied) blending: additive glow vanishes on a light ground gl.disable(gl.DEPTH_TEST);

  // tiny matrix helpers (column-major, as WebGL wants)
  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
  const norm = (a) => { const l = Math.hypot(a[0], a[1], a[2]) || 1; return [a[0] / l, a[1] / l, a[2] / l]; };
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const lookAt = (eye, at) => {
    const f = norm(sub(at, eye)), r = norm(cross(f, [0, 1, 0])), u = cross(r, f);
    return { m: new Float32Array([r[0], u[0], -f[0], 0, r[1], u[1], -f[1], 0, r[2], u[2], -f[2], 0, -dot(r, eye), -dot(u, eye), dot(f, eye), 1]), f, r, u };
  };
  const persp = (fov, asp, n, fa) => { const t = 1 / Math.tan(fov / 2); return new Float32Array([t / asp, 0, 0, 0, 0, t, 0, 0, 0, 0, (fa + n) / (n - fa), -1, 0, 0, 2 * fa * n / (n - fa), 0]); };
  const lerp = (a, b, t) => a + (b - a) * t;

  // input: pointer over the stage parts the sea; the graph's own events send shockwaves
  const P = { tx: 0, ty: 0, x: 0, y: 0, inside: false, last: 0, act: 0, world: [0, 0, 0] };
  stage.addEventListener("pointermove", (e) => {
    const b = cvs.getBoundingClientRect();
    P.tx = ((e.clientX - b.left) / b.width) * 2 - 1; P.ty = -(((e.clientY - b.top) / b.height) * 2 - 1);
    P.inside = true; P.last = performance.now();
  }, { passive: true });
  stage.addEventListener("pointerleave", () => { P.inside = false; }, { passive: true });

  const S = { ripple: 0, rippleR: 0, heat: 0, boost: 0, stream: 0, t0: performance.now() / 1000, born: performance.now() };
  const surge = (power = 1) => {
    S.ripple = Math.max(S.ripple, power); S.rippleR = 0.5; S.heat = Math.max(S.heat, power); S.boost = Math.max(S.boost, power);
    if (calm.matches) draw(performance.now());
    else wake();
  };
  window.vexSea = { surge };

  // what lights the sea: a query result that lit nodes, any query result, a simulated upgrade, the agent
  const watch = (sel, opts, fn) => { const el = document.querySelector(sel); if (el) new MutationObserver(fn).observe(el, opts); };
  const hook = () => {
    const toast = document.querySelector(".lit-toast");
    if (toast) new MutationObserver(() => { if (!toast.classList.contains("hidden")) surge(1); }).observe(toast, { attributes: true, attributeFilter: ["class"] });
    watch("#result", { childList: true }, () => surge(0.55));
    watch("#chat", { childList: true }, () => surge(0.35));
    watch("#detail", { childList: true, subtree: true }, (ms) => { if (ms.some((m) => m.target.id === "sim-out" && m.addedNodes.length)) surge(0.8); });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", hook); else setTimeout(hook, 0);

  let W = 0, H = 0, dpr = 1;
  const resize = () => {
    const b = cvs.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    W = Math.max(1, Math.round(b.width * dpr)); H = Math.max(1, Math.round(b.height * dpr));
    if (cvs.width !== W || cvs.height !== H) { cvs.width = W; cvs.height = H; }
    gl.viewport(0, 0, W, H);
    gl.uniform1f(U.uDpr, dpr);
    if (calm.matches || !running) draw(performance.now());
  };

  const fovR = K.fov * Math.PI / 180;
  function draw(now) {
    const t = now / 1000, dt = Math.min(0.05, t - S.t0); S.t0 = t;
    const still = calm.matches;
    P.x = lerp(P.x, P.inside ? P.tx : 0, 0.06); P.y = lerp(P.y, P.inside ? P.ty : 0, 0.06);
    S.stream += still ? 0 : dt * K.flow * 8.0 * (1 + S.boost * 1.8);
    if (!still) {
      S.rippleR += dt * 14; S.ripple *= Math.pow(0.42, dt); S.heat *= Math.pow(0.35, dt); S.boost *= Math.pow(0.3, dt);
    }
    const asp = W / H;
    const eye = [K.cam[0] + P.x * K.parallax, K.cam[1] + P.y * K.parallax * 0.3, K.cam[2]];
    const at = [P.x * K.parallax * 0.5, K.look[1], K.look[2]];
    const cam = lookAt(eye, at);
    // cursor onto the sea plane (y = 0)
    let tgt = [0, 0, 0];
    if (P.inside) {
      const th = Math.tan(fovR / 2);
      const dir = norm([0, 1, 2].map((i) => cam.f[i] + P.tx * th * asp * cam.r[i] + P.ty * th * cam.u[i]));
      if (dir[1] < -1e-3) { const s = -eye[1] / dir[1]; tgt = [eye[0] + dir[0] * s, 0, eye[2] + dir[2] * s]; }
    }
    P.world = P.world.map((v, i) => lerp(v, tgt[i], 0.12));
    const idle = (now - P.last) / 1000;
    P.act += (((P.inside && idle < 3) ? 1 : 0) - P.act) * 0.06;
    gl.uniformMatrix4fv(U.uProj, false, persp(fovR, asp, 0.1, 400));
    gl.uniformMatrix4fv(U.uView, false, cam.m);
    gl.uniform1f(U.uTime, still ? 12 : t);
    gl.uniform1f(U.uStream, S.stream);
    gl.uniform1f(U.uWave, K.waveHeight * (1 + S.boost * 0.9));
    gl.uniform1f(U.uRipple, still ? 0 : S.ripple);
    gl.uniform1f(U.uRippleR, S.rippleR);
    gl.uniform1f(U.uHeat, S.heat);
    gl.uniform1f(U.uAct, P.act);
    gl.uniform3fv(U.uCursor, P.world);
    const dim = document.body.dataset.view === "3d" ? 0.7 : 1;
    gl.uniform1f(U.uBrightness, K.brightness * dim);
    gl.uniform1f(U.uAppear, still ? 1 : Math.max(0, Math.min(1, ((now - S.born) / 1000 - 0.2) / 1.4)));
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.POINTS, 0, NX * NZ);
  }

  // run only while the stage is on screen and the tab is visible; reduced motion draws one frame
  let running = false, onScreen = true, raf = 0;
  const loop = (now) => { if (!running) return; draw(now); raf = requestAnimationFrame(loop); };
  function wake() {
    const go = onScreen && !document.hidden && !calm.matches;
    if (go && !running) { running = true; S.t0 = performance.now() / 1000; raf = requestAnimationFrame(loop); }
    else if (!go && running) { running = false; cancelAnimationFrame(raf); }
  }
  new IntersectionObserver((es) => { onScreen = es[0].isIntersecting; wake(); }).observe(stage);
  new ResizeObserver(resize).observe(cvs);
  document.addEventListener("visibilitychange", wake);
  calm.addEventListener?.("change", () => { wake(); draw(performance.now()); });
  cvs.addEventListener("webglcontextlost", (e) => { e.preventDefault(); running = false; cvs.style.display = "none"; });
  resize(); wake();
})();
