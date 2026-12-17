/* Scam Guard — WebGL hero: a living particle sphere (decorative only).

   A display layer and nothing more. It renders a large breathing SPHERE made of
   thousands of glowing points, with a continuous stream of particles flung
   outward from its surface, a soft halo, and a distant starfield. It never reads
   a message, computes a verdict, or fetches anything.

   app.js drives it with:
     Scene3D.setState("idle" | "processing" | "verdict", key)
     Scene3D.setIntensity(0..1)
     Scene3D.setPlanetVisible(true|false)   // fades the whole sphere in/out

   Built on the locally vendored Three.js (r128, global THREE). If WebGL or THREE
   is unavailable the module no-ops and the UI works unchanged. */
"use strict";

window.Scene3D = (function () {
  const NOOP = { setState: function () {}, setIntensity: function () {}, setPlanetVisible: function () {} };
  const canvas = document.getElementById("bg3d");
  if (!canvas || typeof THREE === "undefined") return NOOP;

  const REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Palette — gold core, verdict colours for the result.
  const CORE = 0xd9a441;      // idle core gold
  const CORE_HI = 0xf4d98b;   // bright gold
  const VERDICT_COLOR = {
    scam: 0xe2574c, suspicious: 0xe0a33a, benign: 0x4bb377,
    unsure: 0x9a8f7d, incomplete: 0x9a8f7d,
  };

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: canvas, antialias: true, alpha: true });
  } catch (e) { return NOOP; }
  renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(0x000000, 0);

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x0a0806, 0.016);

  const camera = new THREE.PerspectiveCamera(55, window.innerWidth / window.innerHeight, 0.1, 400);
  camera.position.set(0, 0.4, 16);
  camera.lookAt(0, 0, 0);

  // The whole scene lives in one group we can fade / tilt.
  const world = new THREE.Group();
  scene.add(world);

  const glowTex = radialGlowTexture(0xffffff);
  const R = 4.7; // sphere radius

  // ---- 1. The sphere shell: thousands of points on a fibonacci sphere ----
  const SHELL = 5200;
  const shellGeo = new THREE.BufferGeometry();
  const shellPos = new Float32Array(SHELL * 3);
  const shellBase = new Float32Array(SHELL * 3);  // unit directions
  const shellStart = new Float32Array(SHELL * 3); // scattered start (assemble-on-load)
  const shellPhase = new Float32Array(SHELL);     // per-point breathing phase
  const gold = (Math.sqrt(5) + 1) / 2;
  for (let i = 0; i < SHELL; i++) {
    // even distribution (fibonacci sphere)
    const y = 1 - (i / (SHELL - 1)) * 2;
    const rad = Math.sqrt(Math.max(0, 1 - y * y));
    const th = 2 * Math.PI * i / gold;
    const x = Math.cos(th) * rad, z = Math.sin(th) * rad;
    shellBase[i * 3] = x; shellBase[i * 3 + 1] = y; shellBase[i * 3 + 2] = z;
    shellPhase[i] = Math.random() * Math.PI * 2;
    // scattered cloud the sphere assembles out of on first load
    const sr = 14 + Math.random() * 24, sth = Math.random() * Math.PI * 2, sph = Math.acos(2 * Math.random() - 1);
    shellStart[i * 3] = sr * Math.sin(sph) * Math.cos(sth);
    shellStart[i * 3 + 1] = sr * Math.cos(sph);
    shellStart[i * 3 + 2] = sr * Math.sin(sph) * Math.sin(sth);
    shellPos[i * 3] = shellStart[i * 3];
    shellPos[i * 3 + 1] = shellStart[i * 3 + 1];
    shellPos[i * 3 + 2] = shellStart[i * 3 + 2];
  }
  shellGeo.setAttribute("position", new THREE.BufferAttribute(shellPos, 3));
  const shellMat = new THREE.PointsMaterial({
    color: CORE, size: 0.085, map: glowTex, transparent: true, opacity: 0.95,
    blending: THREE.AdditiveBlending, depthWrite: false, sizeAttenuation: true,
  });
  const shell = new THREE.Points(shellGeo, shellMat);
  world.add(shell);

  // a second, sparser inner cloud for depth
  const INNER = 1400;
  const innerGeo = new THREE.BufferGeometry();
  const innerPos = new Float32Array(INNER * 3);
  for (let i = 0; i < INNER; i++) {
    const u = Math.random(), v = Math.random();
    const th = 2 * Math.PI * u, ph = Math.acos(2 * v - 1);
    const rr = R * (0.2 + 0.78 * Math.cbrt(Math.random()));
    innerPos[i * 3] = rr * Math.sin(ph) * Math.cos(th);
    innerPos[i * 3 + 1] = rr * Math.cos(ph);
    innerPos[i * 3 + 2] = rr * Math.sin(ph) * Math.sin(th);
  }
  innerGeo.setAttribute("position", new THREE.BufferAttribute(innerPos, 3));
  const innerMat = new THREE.PointsMaterial({
    color: CORE_HI, size: 0.05, map: glowTex, transparent: true, opacity: 0.4,
    blending: THREE.AdditiveBlending, depthWrite: false,
  });
  const innerCloud = new THREE.Points(innerGeo, innerMat);
  world.add(innerCloud);

  // ---- 2. Emitted particles: streaming outward from the surface ----
  const EMIT = 2000;
  const emitGeo = new THREE.BufferGeometry();
  const emitPos = new Float32Array(EMIT * 3);
  const emitCol = new Float32Array(EMIT * 3);
  const emitVel = new Float32Array(EMIT * 3);
  const emitLife = new Float32Array(EMIT);
  const emitMax = new Float32Array(EMIT);
  function spawn(i, boost) {
    // pick a random point on the shell, fling it radially outward with spread
    const k = (Math.random() * SHELL) | 0;
    const dx = shellBase[k * 3], dy = shellBase[k * 3 + 1], dz = shellBase[k * 3 + 2];
    emitPos[i * 3] = dx * R; emitPos[i * 3 + 1] = dy * R; emitPos[i * 3 + 2] = dz * R;
    const sp = (0.012 + Math.random() * 0.03) * (boost || 1);
    const jx = (Math.random() - 0.5) * 0.02, jy = (Math.random() - 0.5) * 0.02, jz = (Math.random() - 0.5) * 0.02;
    emitVel[i * 3] = dx * sp + jx; emitVel[i * 3 + 1] = dy * sp + jy; emitVel[i * 3 + 2] = dz * sp + jz;
    emitMax[i] = 70 + Math.random() * 90;
    emitLife[i] = emitMax[i];
  }
  for (let i = 0; i < EMIT; i++) {
    spawn(i, 1);
    emitLife[i] = Math.random() * emitMax[i]; // stagger so the stream is continuous from frame 1
  }
  emitGeo.setAttribute("position", new THREE.BufferAttribute(emitPos, 3));
  emitGeo.setAttribute("color", new THREE.BufferAttribute(emitCol, 3));
  const emitMat = new THREE.PointsMaterial({
    size: 0.12, map: glowTex, vertexColors: true, transparent: true, opacity: 0.95,
    blending: THREE.AdditiveBlending, depthWrite: false,
  });
  const emit = new THREE.Points(emitGeo, emitMat);
  world.add(emit);

  // ---- 3. Halo glow behind the sphere ----
  const halo = new THREE.Sprite(new THREE.SpriteMaterial({
    map: radialGlowTexture(CORE), color: 0xffffff, transparent: true, opacity: 0.55,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  halo.scale.setScalar(R * 5.2);
  halo.position.set(0, 0, -1.5);
  world.add(halo);

  // ---- 4. Distant starfield ----
  const STARS = 520;
  const starGeo = new THREE.BufferGeometry();
  const starPos = new Float32Array(STARS * 3);
  for (let i = 0; i < STARS; i++) {
    const r = 26 + Math.random() * 60, th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1);
    starPos[i * 3] = r * Math.sin(ph) * Math.cos(th);
    starPos[i * 3 + 1] = r * Math.cos(ph);
    starPos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th) - 10;
  }
  starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
  const stars = new THREE.Points(starGeo, new THREE.PointsMaterial({
    color: 0x8a7446, size: 0.09, map: glowTex, transparent: true, opacity: 0.5,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  world.add(stars);

  // ---- animated params ----
  const params = {
    color: new THREE.Color(CORE), colorT: new THREE.Color(CORE),
    energy: 1, energyT: 1,         // emission + motion
    glow: 1, glowT: 1,
    vis: 1, visT: 1,               // whole-sphere fade
    intensity: 1,
    burst: 0,                      // transient burst factor on verdict
  };
  let mode = "idle";
  const _c = new THREE.Color();

  function setState(next, key) {
    if (next === "processing") {
      mode = "processing";
      params.colorT.setHex(CORE_HI); params.energyT = 2.4; params.glowT = 1.6;
    } else if (next === "verdict") {
      mode = "verdict";
      const hex = VERDICT_COLOR[key] != null ? VERDICT_COLOR[key] : CORE;
      params.colorT.setHex(hex); params.energyT = 1.5; params.glowT = 1.9;
      params.color.lerp(params.colorT, 0.55); // head-start so the verdict colour lands fast
      params.burst = 1; // one outward shock of particles
    } else {
      mode = "idle";
      params.colorT.setHex(CORE); params.energyT = 1; params.glowT = 1;
    }
  }
  function setIntensity(v) { params.intensity = Math.max(0, Math.min(1, v)); }
  function setPlanetVisible(b) { params.visT = b ? 1 : 0; }

  // ---- pointer parallax ----
  let tmx = 0, tmy = 0, mx = 0, my = 0;
  let hasPointer = false;
  const coarse = window.matchMedia && window.matchMedia("(pointer: coarse)").matches;
  if (!coarse) {
    window.addEventListener("pointermove", function (e) {
      tmx = (e.clientX / window.innerWidth) * 2 - 1;
      tmy = (e.clientY / window.innerHeight) * 2 - 1;
      hasPointer = true;
    }, { passive: true });
    window.addEventListener("pointerleave", function () { hasPointer = false; }, { passive: true });
  }
  // click / tap anywhere → shockwave burst from the sphere
  window.addEventListener("pointerdown", function () {
    params.burst = Math.min(1.25, params.burst + 0.75);
    params.glow = Math.max(params.glow, 1.6);
  }, { passive: true });

  // cursor projected onto the sphere's plane (z = 0), for the interactive bulge
  const pointerW = new THREE.Vector3();
  const _nd = new THREE.Vector3();
  const _pl = new THREE.Vector3();
  function updatePointerWorld() {
    if (coarse || !hasPointer) { pointerW.set(0, 0, 40); return; } // park it far away = no bulge
    _nd.set(tmx, -tmy, 0.5).unproject(camera).sub(camera.position).normalize();
    if (Math.abs(_nd.z) < 1e-4) { pointerW.set(0, 0, 40); return; }
    const tp = -camera.position.z / _nd.z;
    pointerW.set(camera.position.x + _nd.x * tp, camera.position.y + _nd.y * tp, 0);
  }

  function onResize() {
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight, false);
    if (REDUCED) renderer.render(scene, camera);
  }
  window.addEventListener("resize", onResize);

  let paused = false;
  document.addEventListener("visibilitychange", function () {
    paused = document.hidden;
    if (!paused && !REDUCED) requestAnimationFrame(loop);
  });

  let t = 0;
  let intro = 0; // 0 → 1 assemble-from-dust progress
  const BULGE_R = 3.3, BULGE_K = 2.2; // interactive bulge reach + strength
  function frame() {
    t += 1;
    const I = 0.3 + params.intensity * 0.7; // floor so it always looks alive
    if (intro < 1) intro = Math.min(1, intro + 0.009);
    const asm = intro >= 1 ? 1 : intro * intro * (3 - 2 * intro); // smoothstep
    params.color.lerp(params.colorT, 0.05);
    params.energy += (params.energyT - params.energy) * 0.05;
    params.glow += (params.glowT - params.glow) * 0.06;
    params.vis += (params.visT - params.vis) * 0.1;
    if (params.burst > 0) params.burst *= 0.92;

    const en = params.energy * I;
    const vis = params.vis;
    const cr = params.color.r, cg = params.color.g, cb = params.color.b;

    updatePointerWorld();
    shell.updateMatrixWorld();
    _pl.copy(pointerW); shell.worldToLocal(_pl); // cursor in the sphere's own (rotating) frame
    const px = _pl.x, py = _pl.y, pz = _pl.z;
    const bulge = BULGE_K * asm * (1 + params.burst * 0.8);

    // breathing sphere shell + assemble-on-load + cursor bulge
    const sPos = shellGeo.attributes.position.array;
    const breathe = 1 + Math.sin(t * 0.012) * 0.03 + params.burst * 0.12;
    for (let i = 0; i < SHELL; i++) {
      const bx = shellBase[i * 3], by = shellBase[i * 3 + 1], bz = shellBase[i * 3 + 2];
      let rr = R * (breathe + Math.sin(t * 0.03 + shellPhase[i]) * 0.012);
      let tx = bx * rr, ty = by * rr, tz = bz * rr;
      // interactive bulge: points near the cursor push outward
      if (bulge > 0.001) {
        const dx = tx - px, dy = ty - py, dz = tz - pz;
        const d2 = dx * dx + dy * dy + dz * dz;
        if (d2 < BULGE_R * BULGE_R) {
          const d = Math.sqrt(d2), f = 1 - d / BULGE_R, k = f * f * bulge;
          tx += bx * k; ty += by * k; tz += bz * k;
        }
      }
      if (asm < 1) { // still assembling from the scattered cloud
        tx = shellStart[i * 3] + (tx - shellStart[i * 3]) * asm;
        ty = shellStart[i * 3 + 1] + (ty - shellStart[i * 3 + 1]) * asm;
        tz = shellStart[i * 3 + 2] + (tz - shellStart[i * 3 + 2]) * asm;
      }
      sPos[i * 3] = tx; sPos[i * 3 + 1] = ty; sPos[i * 3 + 2] = tz;
    }
    shellGeo.attributes.position.needsUpdate = true;
    shellMat.color.copy(params.color);
    shellMat.opacity = 0.92 * vis * (0.85 + 0.15 * Math.sin(t * 0.05));
    _c.copy(params.color).lerp(new THREE.Color(0xffffff), 0.5);
    innerMat.color.copy(_c);
    innerMat.opacity = 0.4 * vis;

    // slow sphere rotation
    shell.rotation.y += 0.0016 * en;
    innerCloud.rotation.y -= 0.0022 * en;
    shell.rotation.x = Math.sin(t * 0.003) * 0.08;

    // emitted stream
    const ePos = emitGeo.attributes.position.array;
    const eCol = emitGeo.attributes.color.array;
    const spawnBoost = 1 + params.burst * 3;
    const velScale = en * (1 + params.burst * 2.2);
    for (let i = 0; i < EMIT; i++) {
      emitLife[i] -= 1 * I;
      if (emitLife[i] <= 0) { spawn(i, spawnBoost); }
      ePos[i * 3] += emitVel[i * 3] * velScale;
      ePos[i * 3 + 1] += emitVel[i * 3 + 1] * velScale;
      ePos[i * 3 + 2] += emitVel[i * 3 + 2] * velScale;
      // fade in over first 20%, out over the tail
      const lf = emitLife[i] / emitMax[i];            // 1 -> 0
      const fade = lf > 0.85 ? (1 - lf) / 0.15 : lf;  // ease in then out
      const b = fade * vis;
      eCol[i * 3] = cr * b; eCol[i * 3 + 1] = cg * b; eCol[i * 3 + 2] = cb * b;
    }
    emitGeo.attributes.position.needsUpdate = true;
    emitGeo.attributes.color.needsUpdate = true;
    emit.rotation.copy(shell.rotation);

    // halo
    halo.material.color.copy(params.color);
    halo.material.opacity = (0.4 + 0.18 * Math.sin(t * 0.04)) * params.glow * vis;
    halo.scale.setScalar(R * (5 + Math.sin(t * 0.02) * 0.3 + params.burst * 1.2));

    stars.rotation.y += 0.0003 * I;

    // camera parallax
    mx += (tmx - mx) * 0.04; my += (tmy - my) * 0.04;
    camera.position.x = mx * 2.2;
    camera.position.y = 0.4 - my * 1.4;
    camera.lookAt(0, 0, 0);

    renderer.render(scene, camera);
  }

  function loop() { if (paused || REDUCED) return; frame(); requestAnimationFrame(loop); }
  if (REDUCED) { intro = 1; frame(); renderer.render(scene, camera); } // show the sphere already assembled
  else requestAnimationFrame(loop);

  // ---- texture helper ----
  function radialGlowTexture(hex) {
    const c = document.createElement("canvas"); c.width = c.height = 128;
    const g = c.getContext("2d");
    const col = new THREE.Color(hex);
    const r = Math.round(col.r * 255), gg = Math.round(col.g * 255), bb = Math.round(col.b * 255);
    const grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    grad.addColorStop(0, "rgba(" + r + "," + gg + "," + bb + ",1)");
    grad.addColorStop(0.3, "rgba(" + r + "," + gg + "," + bb + ",0.55)");
    grad.addColorStop(1, "rgba(" + r + "," + gg + "," + bb + ",0)");
    g.fillStyle = grad; g.fillRect(0, 0, 128, 128);
    return new THREE.CanvasTexture(c);
  }

  return { setState: setState, setIntensity: setIntensity, setPlanetVisible: setPlanetVisible };
})();
