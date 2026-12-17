/* Scam Guard — WebGL backdrop (decorative only).

   A display layer and nothing more: it renders a 3D "forensic portal" (gold
   concentric rings, a light beam, drifting embers, a particle field) behind the
   app. It never reads a message, computes a verdict, or fetches anything.
   app.js drives it with Scene3D.setState("idle" | "processing" | "verdict", key)
   and Scene3D.setIntensity(0..1).

   Built on the locally vendored Three.js (r128, global THREE). If WebGL or THREE
   is unavailable the module no-ops and the UI works unchanged. */
"use strict";

window.Scene3D = (function () {
  const NOOP = { setState: function () {}, setIntensity: function () {}, setPlanetVisible: function () {} };
  const canvas = document.getElementById("bg3d");
  if (!canvas || typeof THREE === "undefined") return NOOP;

  let REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const GOLD = 0xd9a441;
  const GOLD_HI = 0xf4d98b;
  const VERDICT_COLOR = {
    scam: 0xe2574c, suspicious: 0xe8c06a, benign: 0x4bb377,
    unsure: 0x9a8f7d, incomplete: 0x9a8f7d,
  };

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: canvas, antialias: true, alpha: true });
  } catch (e) { return NOOP; }
  renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(0x000000, 0); // transparent: the screen's background image shows through

  const scene = new THREE.Scene();
  scene.background = null; // transparent
  scene.fog = new THREE.FogExp2(0x0a0806, 0.022);

  const camera = new THREE.PerspectiveCamera(52, window.innerWidth / window.innerHeight, 0.1, 200);
  camera.position.set(0, 3.4, 16);
  camera.lookAt(0, 0.4, 0);

  scene.add(new THREE.AmbientLight(0x4a3a24, 0.8));
  const key = new THREE.PointLight(GOLD_HI, 1.2, 60);
  key.position.set(0, 6, 8);
  scene.add(key);

  // ---- gold ring portal ----
  const portal = new THREE.Group();
  portal.position.y = -1.6;
  scene.add(portal);

  const rings = [];
  const radii = [3.1, 4.3, 5.7, 7.3, 9.1];
  radii.forEach(function (r, i) {
    const geo = new THREE.TorusGeometry(r, 0.035 + i * 0.006, 10, 180);
    const mat = new THREE.MeshBasicMaterial({
      color: i % 2 ? GOLD_HI : GOLD, transparent: true, opacity: 0.5 - i * 0.05,
      blending: THREE.AdditiveBlending, depthWrite: false,
    });
    const m = new THREE.Mesh(geo, mat);
    m.rotation.x = -Math.PI / 2;
    m.rotation.z = Math.random() * Math.PI;
    portal.add(m);
    rings.push({ m: m, mat: mat, base: 0.5 - i * 0.05, spin: (i % 2 ? 1 : -1) * (0.0008 + i * 0.0004) });
  });

  // orbiting nodes on the rings (little glowing dots)
  const nodeTex = radialGlowTexture(GOLD_HI);
  const nodes = [];
  for (let i = 0; i < 14; i++) {
    const sp = new THREE.Sprite(new THREE.SpriteMaterial({
      map: nodeTex, color: 0xffffff, transparent: true, opacity: 0.9,
      blending: THREE.AdditiveBlending, depthWrite: false,
    }));
    sp.scale.setScalar(0.5);
    portal.add(sp);
    nodes.push({ sp: sp, r: radii[i % radii.length], a: Math.random() * Math.PI * 2, sp2: (Math.random() < 0.5 ? 1 : -1) * (0.002 + Math.random() * 0.004) });
  }

  // central light beam (billboarded tall glow)
  const beam = new THREE.Sprite(new THREE.SpriteMaterial({
    map: beamTexture(), color: GOLD_HI, transparent: true, opacity: 0.55,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  beam.scale.set(5, 22, 1);
  beam.position.set(0, 4, -0.5);
  scene.add(beam);

  // floor glow
  const floor = new THREE.Sprite(new THREE.SpriteMaterial({
    map: radialGlowTexture(GOLD), color: 0xffffff, transparent: true, opacity: 0.6,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  floor.scale.setScalar(16);
  floor.position.set(0, -1.6, 0);
  scene.add(floor);

  // ---- verdict planet (shown on the results view) ----
  // A large glowing sphere, red for scam / green for safe / amber otherwise.
  const planetGroup = new THREE.Group();
  planetGroup.position.set(-1, -9.5, -3);
  scene.add(planetGroup);
  const planetMat = new THREE.MeshStandardMaterial({
    color: 0x180a0a, emissive: new THREE.Color(0xe2574c), emissiveIntensity: 0.8,
    roughness: 0.9, metalness: 0.05, transparent: true, opacity: 0,
  });
  const planet = new THREE.Mesh(new THREE.SphereGeometry(8, 54, 54), planetMat);
  planetGroup.add(planet);
  // faint lat/long grid over the planet (atmospheric network lines)
  const grid = new THREE.Mesh(
    new THREE.SphereGeometry(8.08, 28, 18),
    new THREE.MeshBasicMaterial({ color: 0xffffff, wireframe: true, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false })
  );
  planetGroup.add(grid);
  const planetGlow = new THREE.Sprite(new THREE.SpriteMaterial({
    map: radialGlowTexture(0xe2574c), color: 0xffffff, transparent: true, opacity: 0,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  planetGlow.scale.setScalar(40);
  planetGroup.add(planetGlow);

  // expanding pulse ring (processing)
  const pulseMat = new THREE.MeshBasicMaterial({
    color: GOLD_HI, transparent: true, opacity: 0, side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending, depthWrite: false,
  });
  const pulse = new THREE.Mesh(new THREE.RingGeometry(2.8, 3.05, 90), pulseMat);
  pulse.rotation.x = -Math.PI / 2;
  pulse.position.y = -1.55;
  portal.add(pulse);
  let pulsePhase = 0;

  // ---- embers rising ----
  const EM = 90;
  const emGeo = new THREE.BufferGeometry();
  const emPos = new Float32Array(EM * 3);
  const emSpd = new Float32Array(EM);
  for (let i = 0; i < EM; i++) {
    emPos[i * 3] = (Math.random() * 2 - 1) * 10;
    emPos[i * 3 + 1] = Math.random() * 16 - 3;
    emPos[i * 3 + 2] = (Math.random() * 2 - 1) * 7 - 2;
    emSpd[i] = 0.006 + Math.random() * 0.016;
  }
  emGeo.setAttribute("position", new THREE.BufferAttribute(emPos, 3));
  const emMat = new THREE.PointsMaterial({
    color: GOLD_HI, size: 0.12, transparent: true, opacity: 0.7,
    blending: THREE.AdditiveBlending, depthWrite: false, map: radialGlowTexture(GOLD_HI),
  });
  const embers = new THREE.Points(emGeo, emMat);
  scene.add(embers);

  // ---- distant star/particle field ----
  const PC = 360;
  const pGeo = new THREE.BufferGeometry();
  const pPos = new Float32Array(PC * 3);
  for (let i = 0; i < PC; i++) {
    const r = 16 + Math.random() * 28, th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1);
    pPos[i * 3] = r * Math.sin(ph) * Math.cos(th);
    pPos[i * 3 + 1] = r * Math.cos(ph) * 0.7 + 4;
    pPos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th) - 8;
  }
  pGeo.setAttribute("position", new THREE.BufferAttribute(pPos, 3));
  const particles = new THREE.Points(pGeo, new THREE.PointsMaterial({
    color: 0x8a6d3a, size: 0.07, transparent: true, opacity: 0.5,
    blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  scene.add(particles);

  // ---- animated params ----
  const params = {
    speed: 1, speedT: 1,
    glow: 1, glowT: 1,
    color: new THREE.Color(GOLD), colorT: new THREE.Color(GOLD),
    pulseOn: 0, pulseOnT: 0,
    view: 0, viewT: 0, // 0 = ring portal, 1 = results planet
    planetColor: new THREE.Color(0xe2574c), planetColorT: new THREE.Color(0xe2574c),
    planetVis: 1, planetVisT: 1, // hidden when the user supplies a results background image
    intensity: 1,
  };
  let mode = "idle", verdictHold = 0;

  function setState(next, key) {
    if (next === "processing") {
      mode = "processing"; params.speedT = 2.6; params.glowT = 1.7;
      params.colorT.setHex(GOLD_HI); params.pulseOnT = 1; params.viewT = 0;
    } else if (next === "verdict") {
      mode = "verdict";
      const c = VERDICT_COLOR[key] != null ? VERDICT_COLOR[key] : GOLD;
      params.speedT = 1.3; params.glowT = 1.9; params.colorT.setHex(c); params.pulseOnT = 0;
      params.viewT = 1; params.planetColorT.setHex(c); // results: show the planet, tinted
      verdictHold = 0; // hold the planet view until the user leaves results
    } else {
      mode = "idle"; params.speedT = 1; params.glowT = 1; params.colorT.setHex(GOLD); params.pulseOnT = 0; params.viewT = 0;
    }
  }
  function setIntensity(v) { params.intensity = Math.max(0, Math.min(1, v)); }
  // Hide the WebGL planet when a results background image is supplied (and vice-versa).
  function setPlanetVisible(b) { params.planetVisT = b ? 1 : 0; }

  // ---- pointer parallax ----
  let tmx = 0, tmy = 0, mx = 0, my = 0;
  if (!(window.matchMedia && window.matchMedia("(pointer: coarse)").matches)) {
    window.addEventListener("pointermove", function (e) {
      tmx = (e.clientX / window.innerWidth) * 2 - 1;
      tmy = (e.clientY / window.innerHeight) * 2 - 1;
    }, { passive: true });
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
  function frame() {
    t += 1;
    const I = 0.25 + params.intensity * 0.75; // intensity floor so it never fully stops looking alive
    params.speed += (params.speedT - params.speed) * 0.05;
    params.glow += (params.glowT - params.glow) * 0.06;
    params.color.lerp(params.colorT, 0.06);
    params.pulseOn += (params.pulseOnT - params.pulseOn) * 0.08;
    params.view += (params.viewT - params.view) * 0.08;
    params.planetVis += (params.planetVisT - params.planetVis) * 0.12;
    params.planetColor.lerp(params.planetColorT, 0.06);
    if (verdictHold > 0) { verdictHold -= 1; if (verdictHold === 0 && mode === "verdict") setState("idle"); }

    const spd = params.speed * I;
    const pf = 1 - params.view; // portal fades as the planet comes in

    // rings
    for (let i = 0; i < rings.length; i++) {
      const r = rings[i];
      r.m.rotation.z += r.spin * spd * 6;
      r.mat.opacity = r.base * params.glow * pf;
      r.mat.color.lerp(params.color, 0.04);
    }
    // nodes orbit
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      n.a += n.sp2 * spd * 6;
      n.sp.position.set(Math.cos(n.a) * n.r, 0.05, Math.sin(n.a) * n.r);
      n.sp.material.color.lerp(params.color, 0.04);
      n.sp.material.opacity = 0.9 * params.glow * pf;
    }
    portal.rotation.y = Math.sin(t * 0.004) * 0.15 + mx * 0.25;

    // beam + floor glow
    beam.material.opacity = (0.4 + 0.15 * Math.sin(t * 0.05)) * params.glow * pf;
    beam.material.color.lerp(params.color, 0.04);
    floor.material.color.lerp(params.color, 0.04);
    floor.material.opacity = 0.5 * params.glow * pf;
    key.color.lerp(params.color, 0.04);

    // pulse ring
    pulsePhase += 0.012 * spd;
    const pp = pulsePhase % 1;
    pulse.scale.setScalar(0.8 + pp * 2.4);
    pulse.material.opacity = params.pulseOn * (1 - pp) * 0.7 * pf;
    pulse.material.color.copy(params.color);

    // verdict planet
    planet.rotation.y += 0.0012 * I;
    grid.rotation.y -= 0.0009 * I;
    planetMat.emissive.copy(params.planetColor);
    planetMat.emissiveIntensity = 0.55 + 0.2 * Math.sin(t * 0.04);
    const pv = params.view * params.planetVis;
    planetMat.opacity = pv;
    grid.material.color.copy(params.planetColor);
    grid.material.opacity = pv * 0.14;
    planetGlow.material.color.copy(params.planetColor);
    planetGlow.material.opacity = pv * 0.75;

    // embers
    const ePos = emGeo.attributes.position.array;
    for (let i = 0; i < EM; i++) {
      ePos[i * 3 + 1] += emSpd[i] * spd;
      if (ePos[i * 3 + 1] > 14) { ePos[i * 3 + 1] = -3; ePos[i * 3] = (Math.random() * 2 - 1) * 10; }
    }
    emGeo.attributes.position.needsUpdate = true;
    emMat.opacity = 0.6 * params.glow * pf;

    particles.rotation.y += 0.0004 * spd;

    // camera parallax
    mx += (tmx - mx) * 0.04; my += (tmy - my) * 0.04;
    camera.position.x = mx * 1.6;
    camera.position.y = 3.4 - my * 1.0;
    camera.lookAt(0, 0.4, 0);

    renderer.render(scene, camera);
  }

  function loop() { if (paused || REDUCED) return; frame(); requestAnimationFrame(loop); }

  if (REDUCED) { frame(); renderer.render(scene, camera); }
  else requestAnimationFrame(loop);

  // ---- texture helpers ----
  function radialGlowTexture(hex) {
    const c = document.createElement("canvas"); c.width = c.height = 128;
    const g = c.getContext("2d");
    const col = new THREE.Color(hex);
    const r = Math.round(col.r * 255), gg = Math.round(col.g * 255), bb = Math.round(col.b * 255);
    const grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    grad.addColorStop(0, "rgba(" + r + "," + gg + "," + bb + ",1)");
    grad.addColorStop(0.35, "rgba(" + r + "," + gg + "," + bb + ",0.4)");
    grad.addColorStop(1, "rgba(" + r + "," + gg + "," + bb + ",0)");
    g.fillStyle = grad; g.fillRect(0, 0, 128, 128);
    return new THREE.CanvasTexture(c);
  }
  function beamTexture() {
    const c = document.createElement("canvas"); c.width = 64; c.height = 256;
    const g = c.getContext("2d");
    const grad = g.createLinearGradient(0, 0, 0, 256);
    grad.addColorStop(0, "rgba(244,217,139,0)");
    grad.addColorStop(0.5, "rgba(244,217,139,0.55)");
    grad.addColorStop(1, "rgba(244,217,139,0)");
    g.fillStyle = grad; g.fillRect(0, 0, 64, 256);
    // horizontal falloff
    const h = g.createLinearGradient(0, 0, 64, 0);
    h.addColorStop(0, "rgba(0,0,0,1)"); h.addColorStop(0.5, "rgba(0,0,0,0)"); h.addColorStop(1, "rgba(0,0,0,1)");
    g.globalCompositeOperation = "destination-out"; g.fillStyle = h; g.fillRect(0, 0, 64, 256);
    return new THREE.CanvasTexture(c);
  }

  return { setState: setState, setIntensity: setIntensity, setPlanetVisible: setPlanetVisible };
})();
