/* Scam Guard — forensic UI controller. DISPLAY ONLY.
   It never computes or changes a verdict, score, cue or advice, and never
   fetches a URL found in a message. All message-derived text is rendered with
   textContent. The only network calls are POST /analyze and loading the bundled
   mock demos. No third-party code (Three.js backdrop is vendored & optional). */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const scene = (s, k) => { if (window.Scene3D) window.Scene3D.setState(s, k); };

  // ---- the nine canonical steps (model-decided: extract, detect, advise) ----
  const STEPS = [
    { key: "message_in", label: "Input", model: false, icon: "M3 6h18v12H3z M3 7l9 6 9-6" },
    { key: "ocr", label: "OCR", model: false, icon: "M4 4h4M16 4h4M4 20h4M16 20h4M4 4v4M20 4v4M4 16v4M20 16v4 M8 12h8" },
    { key: "sanitize", label: "Clean", model: false, icon: "M6 3l12 0 M8 3v4a4 4 0 008 0V3 M9 11h6l-1 10H10z" },
    { key: "extract", label: "Extract", model: true, icon: "M12 2v4M12 18v4M2 12h4M18 12h4 M12 8a4 4 0 100 8 4 4 0 000-8z" },
    { key: "verify", label: "Verify", model: false, icon: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z M9 12l2 2 4-4" },
    { key: "detect", label: "Detect", model: true, icon: "M11 4a7 7 0 100 14 7 7 0 000-14z M21 21l-4-4" },
    { key: "guards", label: "Cues", model: false, icon: "M4 6h16M4 12h16M4 18h10" },
    { key: "gate", label: "Gate", model: false, icon: "M3 5h18l-7 8v6l-4-2v-4z" },
    { key: "advise", label: "Advise", model: true, icon: "M4 9v6h4l6 4V5L8 9z M18 9a4 4 0 010 6" },
  ];

  // verdict -> display
  const STATE = {
    scam:       { word: "SCAM",       risk: "High Risk",        ic: "tri",   cls: "scam" },
    suspicious: { word: "SUSPICIOUS", risk: "Elevated Risk",    ic: "tri",   cls: "suspicious" },
    benign:     { word: "NO RED FLAGS", risk: "Low Risk",       ic: "check", cls: "benign" },
    unsure:     { word: "UNSURE",     risk: "Insufficient Data", ic: "q",    cls: "unsure" },
    incomplete: { word: "UNSURE",     risk: "Need Clearer Input", ic: "q",   cls: "incomplete" },
  };
  const STAMP = { scam: ["scam", "SCAM"], suspicious: ["scam", "SUSPECT"], benign: ["safe", "CLEAR"], unsure: ["unsure", "UNSURE"], incomplete: ["unsure", "UNSURE"] };

  function deriveState(r) {
    const d = r.decision;
    if (d === "unsure" && r.reason === "need_clearer_input") return "incomplete";
    return STATE[d] ? d : "unsure";
  }

  const VERDICT_IC = {
    tri: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l10 18H2z"/><path d="M12 9v5M12 18h0"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/></svg>',
    q: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 015 .3c0 1.7-2.5 2-2.5 3.7M12 17h0"/></svg>',
  };

  // ---- reticle logo cloning ----
  const tpl = $("tpl-reticle");
  document.querySelectorAll("[data-reticle]").forEach((host) => {
    host.insertBefore(tpl.content.cloneNode(true), host.firstChild);
  });

  // =====================================================================
  // per-screen background images (you drop these into assets/)
  // results uses the WebGL planet instead, so it has no photo.
  // =====================================================================
  // Hand-built UI mode: no photo backdrops — the WebGL scene (gold portal +
  // red/green verdict planet) and the dark forensic theme are the background,
  // exactly as the reference-matching UI was first built and verified.
  const BG = {
    landing: null, dashboard: null, processing: null,
    results: null, archive: null, settings: null, about: null,
  };
  const RESULTS_BG = {
    scam: null, suspicious: null, benign: null, unsure: null, incomplete: null,
  };
  function applyResultsBackground(stateKey) {
    const url = RESULTS_BG[stateKey];
    if (!url) { setBackground(null); scene("verdict", stateKey); if (window.Scene3D) window.Scene3D.setPlanetVisible(true); return; }
    const img = new Image();
    img.onload = () => { setBackground(url); scene("verdict", stateKey); if (window.Scene3D) window.Scene3D.setPlanetVisible(false); };
    img.onerror = () => { setBackground(null); scene("verdict", stateKey); if (window.Scene3D) window.Scene3D.setPlanetVisible(true); };
    img.src = url;
  }

  let bgLayers = null, bgActive = 0, bgCurrent = "__init__";
  function setBackground(url) {
    if (url === bgCurrent) return;
    bgCurrent = url;
    if (!bgLayers) bgLayers = [$("bgimg-a"), $("bgimg-b")];
    const cur = bgLayers[bgActive], next = bgLayers[bgActive ^ 1];
    if (!url) { cur.classList.remove("show"); next.classList.remove("show"); return; }
    next.style.backgroundImage = "url('" + url + "')";
    next.classList.add("show");
    cur.classList.remove("show");
    bgActive ^= 1;
  }

  // =====================================================================
  // router
  // =====================================================================
  const NAV_SCREENS = { dashboard: 1, archive: 1, settings: 1, about: 1 };
  let current = "landing";
  function showScreen(name) {
    const el = $("s-" + name);
    if (!el) return;
    document.querySelectorAll(".screen").forEach((s) => s.classList.remove("is-active"));
    el.classList.add("is-active");
    el.scrollTop = 0;
    document.body.classList.toggle("nav-open", !!NAV_SCREENS[name]);
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.nav === name));
    document.body.setAttribute("data-screen", name);
    if (name !== "results") { setBackground(BG[name]); if (window.Scene3D) window.Scene3D.setPlanetVisible(true); }
    current = name;
    if (name === "dashboard" || name === "archive") scene("idle");
    if (name === "archive") renderArchive();
  }
  document.addEventListener("click", (e) => {
    if (document.body.classList.contains("showcase")) return; // showcase stage handles its own clicks
    const t = e.target.closest("[data-go]");
    if (t) { e.preventDefault(); showScreen(t.dataset.go); }
  });

  // =====================================================================
  // dashboard intake
  // =====================================================================
  const text = $("text"), charN = $("char-n"), typeTag = $("type-tag");
  text.addEventListener("input", () => {
    charN.textContent = String(text.value.length);
    typeTag.textContent = text.value.trim() ? "01 / TEXT" : "01 / TEXT";
  });
  const fileInput = $("image"), drop = $("drop"), dropSub = $("drop-sub");
  fileInput.addEventListener("change", () => {
    const f = fileInput.files && fileInput.files[0];
    drop.classList.toggle("has-file", !!f);
    dropSub.textContent = f ? f.name : "Drag & drop or click";
  });
  ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("has-file"); }));
  drop.addEventListener("dragleave", () => { if (!fileInput.files.length) drop.classList.remove("has-file"); });
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      fileInput.dispatchEvent(new Event("change"));
    }
  });

  $("intake").addEventListener("submit", (e) => {
    e.preventDefault();
    const textVal = text.value.trim();
    const hasImage = fileInput.files && fileInput.files.length > 0;
    if (!textVal && !hasImage) { toast("Hand over a message or a screenshot first."); return; }

    const data = new FormData();
    if (textVal) data.append("text", textVal);
    if (hasImage) data.append("image", fileInput.files[0]);
    const sid = $("session_id").value.trim();
    if (sid) data.append("session_id", sid);

    beginAnalysis();
    fetch("/analyze", { method: "POST", body: data })
      .then((r) => { if (!r.ok) return r.json().then((j) => Promise.reject(j.detail || "err")).catch(() => Promise.reject("err")); return r.json(); })
      .then((result) => finishAnalysis(result, { mode: "live", message: textVal }))
      .catch(() => {
        // API unreachable (e.g. no key): fall back to a recorded demo, clearly noted.
        fetch("mock/scam.json", { cache: "no-store" }).then((r) => r.json())
          .then((d) => finishAnalysis(d, { mode: "demo", note: "API OFFLINE", message: d._message || "" }))
          .catch(() => { showScreen("dashboard"); toast("The API is unreachable and the demo could not load."); });
      });
  });

  // =====================================================================
  // presenter demos (1/2/3)
  // =====================================================================
  const SCEN_KEYS = { 1: "scam", 2: "blurry", 3: "injection" };
  function loadScenario(name) {
    beginAnalysis();
    fetch("mock/" + name + ".json", { cache: "no-store" }).then((r) => r.json())
      .then((d) => finishAnalysis(d, { mode: "demo", message: d._message || "" }))
      .catch(() => { showScreen("dashboard"); toast("Could not load the recorded demo."); });
  }
  document.addEventListener("keydown", (e) => {
    if (document.body.classList.contains("showcase")) return; // handled by showcase controller
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT") return;
    if (SCEN_KEYS[e.key]) { e.preventDefault(); loadScenario(SCEN_KEYS[e.key]); }
  });

  // =====================================================================
  // processing → results flow
  // =====================================================================
  const pipeline = $("pipeline");
  function buildPipeline() {
    pipeline.textContent = "";
    STEPS.forEach((s, i) => {
      const node = document.createElement("li");
      node.className = "p-node" + (s.model ? " model" : "");
      node.innerHTML =
        '<span class="p-ring"><svg viewBox="0 0 24 24">' +
        s.icon.split(" M").map((p, k) => '<path d="' + (k ? "M" : "") + p + '"/>').join("") +
        '</svg></span><span class="p-name"></span><span class="p-check">✓</span>';
      node.querySelector(".p-name").textContent = s.label;
      pipeline.appendChild(node);
      if (i < STEPS.length - 1) {
        const c = document.createElement("li");
        c.className = "p-conn";
        pipeline.appendChild(c);
      }
    });
  }
  buildPipeline();

  const REDUCED = () => document.body.classList.contains("reduced") || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let runToken = 0;

  function beginAnalysis() {
    const token = ++runToken;
    showScreen("processing");
    scene("processing");
    // reset nodes
    const nodes = pipeline.querySelectorAll(".p-node");
    const conns = pipeline.querySelectorAll(".p-conn");
    nodes.forEach((n) => n.classList.remove("active", "done"));
    conns.forEach((c) => c.classList.remove("filled"));
    return token;
  }

  function animatePipeline(result, done) {
    const token = runToken;
    const nodes = Array.from(pipeline.querySelectorAll(".p-node"));
    const conns = Array.from(pipeline.querySelectorAll(".p-conn"));
    const byStep = {};
    (result.trace || []).forEach((t) => (byStep[t.step] = t));
    if (REDUCED()) {
      nodes.forEach((n, i) => { const t = byStep[i + 1]; n.classList.add(t && t.status === "error" ? "active" : "done"); });
      conns.forEach((c) => c.classList.add("filled"));
      return done();
    }
    const STEP_MS = 230;
    nodes.forEach((n, i) => {
      setTimeout(() => {
        if (token !== runToken) return;
        n.classList.add("active");
        const t = byStep[i + 1];
        const reached = t != null;
        setTimeout(() => {
          if (token !== runToken) return;
          n.classList.remove("active");
          n.classList.add(reached && t.status === "error" ? "active" : "done");
          if (conns[i] && reached) conns[i].classList.add("filled");
        }, STEP_MS * 0.7);
      }, i * STEP_MS);
    });
    setTimeout(() => { if (token === runToken) done(); }, nodes.length * STEP_MS + 450);
  }

  let lastResult = null, lastCtx = null, caseCounter = 1;

  function finishAnalysis(result, ctx) {
    const token = runToken;
    // announce immediately for screen readers (safety: verdict + advice first)
    const stateKey = deriveState(result);
    $("announce").textContent = "Verdict: " + STATE[stateKey].word + ". Advice: " + (result.advice || "");
    animatePipeline(result, () => {
      if (token !== runToken) return;
      renderResults(result, ctx, stateKey);
      showScreen("results");
      applyResultsBackground(stateKey); // photo per verdict, or WebGL planet fallback
      addCase(result, ctx, stateKey);
    });
  }

  // ---- safe cue highlighting (DOM + textContent only) ----
  function highlightInto(el, message, cues) {
    el.textContent = "";
    const ranges = [];
    (cues || []).forEach((cue) => { if (!cue) return; const i = message.indexOf(cue); if (i >= 0) ranges.push([i, i + cue.length]); });
    ranges.sort((a, b) => a[0] - b[0]);
    const clean = []; let lastEnd = -1;
    ranges.forEach((r) => { if (r[0] >= lastEnd) { clean.push(r); lastEnd = r[1]; } });
    let cur = 0;
    clean.forEach(([s, e]) => {
      if (s > cur) el.appendChild(document.createTextNode(message.slice(cur, s)));
      const m = document.createElement("mark"); m.className = "cue"; m.textContent = message.slice(s, e);
      el.appendChild(m); cur = e;
    });
    if (cur < message.length) el.appendChild(document.createTextNode(message.slice(cur)));
  }

  function renderResults(result, ctx, stateKey) {
    const info = STATE[stateKey];
    const results = $("s-results");
    results.setAttribute("data-verdict", stateKey);
    const message = ctx.message || result.transcript || "[screenshot — no readable text found]";

    // case meta
    const caseNo = String(1000 + (caseCounter)).slice(1);
    $("res-case").textContent = caseNo;
    const noteTxt = ctx.mode === "live" ? "LIVE" : (ctx.note || "DEMO");
    $("res-date").textContent = fmtDate(new Date()) + " · " + noteTxt;

    // evidence
    highlightInto($("ev-text"), message, result.cues || []);
    $("ev-text").classList.remove("full");
    $("res-trace").textContent = "Pipeline: " + (result.trace || []).length + " steps traced · model steps 4·6·9";

    // verdict
    $("verdict-ic").innerHTML = VERDICT_IC[info.ic];
    $("verdict-word").textContent = info.word;
    $("verdict-risk").textContent = stateKey === "incomplete" ? "Need Clearer Input" : info.risk;

    // threat score — "unsure" means we could not get a clean read, so there is no
    // real score to show (the backend's sentinel score would read as a misleading
    // 100). Show a dash and an empty bar instead of a number that contradicts UNSURE.
    const score = Number(result.score) || 0;
    const noScore = stateKey === "unsure" || stateKey === "incomplete";
    const threat = Math.round(score * 100);
    $("threat-n").textContent = noScore ? "—" : String(threat);
    const bar = $("threat-bar"); bar.textContent = "";
    const on = noScore ? 0 : Math.round(score * 10);
    for (let i = 0; i < 10; i++) { const s = document.createElement("i"); if (i < on) s.className = "on"; bar.appendChild(s); }

    // warning signs = cues (real, substring-verified)
    const warn = $("warn-list"); warn.textContent = "";
    const cues = (result.cues || []).filter((c) => c && message.indexOf(c) >= 0);
    if (cues.length) {
      cues.forEach((c) => {
        const li = document.createElement("li");
        const ic = document.createElement("span"); ic.className = "wi"; ic.textContent = "⚠";
        const tx = document.createElement("span"); tx.textContent = c;
        li.append(ic, tx); warn.appendChild(li);
      });
    } else {
      const li = document.createElement("li"); li.className = "none";
      li.textContent = stateKey === "benign" ? "No scam cues detected." : "No specific cues flagged.";
      warn.appendChild(li);
    }

    // recommended action from advice (first sentence bold, rest as sub)
    const advice = String(result.advice || "—").trim();
    const parts = advice.split(/(?<=[.!؟?])\s+/).filter((s) => s.trim());
    $("advice-main").textContent = parts[0] || advice;
    $("advice-sub").textContent = parts.slice(1).join(" ");
  }

  $("view-full").addEventListener("click", () => $("ev-text").classList.toggle("full"));
  $("download").addEventListener("click", () => {
    if (!lastResult) return;
    const r = lastResult, k = deriveState(r);
    const lines = [
      "SCAM GUARD — CASE REPORT",
      "Verdict: " + STATE[k].word,
      "Threat score: " + Math.round((Number(r.score) || 0) * 100) + "/100",
      "Cues: " + ((r.cues || []).join(" | ") || "none"),
      "Advice: " + (r.advice || "—"),
      "(Display-only report. Nothing stored server-side.)",
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = "scamguard-case-" + $("res-case").textContent + ".txt"; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });

  // =====================================================================
  // archive (session memory; persisted only when "Keep History" is ON)
  // =====================================================================
  const ARCH_KEY = "sg_history_v1";
  let archive = [];

  function addCase(result, ctx, stateKey) {
    lastResult = result; lastCtx = ctx;
    const entry = {
      id: String(1000 + caseCounter).slice(1),
      date: fmtDate(new Date()),
      state: stateKey,
      score: Math.round((Number(result.score) || 0) * 100),
    };
    caseCounter++;
    $("dash-case").textContent = String(1000 + caseCounter).slice(1);
    archive.unshift(entry);
    if ($("opt-history").checked) persistArchive();
  }
  function persistArchive() { try { localStorage.setItem(ARCH_KEY, JSON.stringify(archive)); } catch (e) {} }
  function loadArchive() {
    try { const raw = localStorage.getItem(ARCH_KEY); if (raw) archive = JSON.parse(raw) || []; } catch (e) { archive = []; }
    // seed a few sample cases so the archive reads well for a demo (clearly samples)
    if (!archive.length) {
      archive = [
        { id: "0003", date: "14 Dec 2026 · 22:15", state: "scam", score: 96, sample: true },
        { id: "0002", date: "13 Dec 2026 · 19:32", state: "benign", score: 12, sample: true },
        { id: "0001", date: "12 Dec 2026 · 18:20", state: "scam", score: 95, sample: true },
      ];
      caseCounter = 4;
    } else {
      caseCounter = archive.length + 1;
    }
    $("dash-case").textContent = String(1000 + caseCounter).slice(1);
  }

  function renderArchive() {
    const grid = $("case-grid"); grid.textContent = "";
    const q = ($("arch-search").value || "").toLowerCase();
    const filt = $("arch-filter").value;
    const rows = archive.filter((c) => {
      if (filt !== "all") { const s = c.state === "incomplete" ? "unsure" : c.state; if (s !== filt) return false; }
      if (q && c.id.toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
    if (!rows.length) {
      const d = document.createElement("div"); d.className = "archive-empty";
      d.textContent = "No cases match. Run an investigation to build your archive.";
      grid.appendChild(d); return;
    }
    rows.forEach((c) => {
      const stamp = STAMP[c.state] || STAMP.unsure;
      const card = document.createElement("div"); card.className = "panel case-card rise";
      card.innerHTML =
        '<div class="cc-id"></div><div class="cc-date"></div>' +
        '<span class="stamp ' + stamp[0] + '"></span>' +
        '<div class="cc-score">Score: <b></b>/100</div>' +
        '<button class="btn-ghost cc-report" type="button">View Report →</button>';
      card.querySelector(".cc-id").textContent = "CASE #" + c.id;
      card.querySelector(".cc-date").textContent = c.date;
      card.querySelector(".stamp").textContent = stamp[1];
      card.querySelector(".cc-score b").textContent = String(c.score);
      grid.appendChild(card);
    });
  }
  $("arch-search").addEventListener("input", renderArchive);
  $("arch-filter").addEventListener("change", renderArchive);

  // =====================================================================
  // settings
  // =====================================================================
  const optIntensity = $("opt-intensity"), intensityVal = $("intensity-val");
  function applyIntensity() {
    const v = Number(optIntensity.value) / 100;
    if (window.Scene3D) window.Scene3D.setIntensity(v);
    intensityVal.textContent = v < 0.2 ? "Minimal" : v < 0.45 ? "Subtle" : v < 0.75 ? "Balanced" : "Cinematic";
  }
  optIntensity.addEventListener("input", applyIntensity);

  $("opt-reduced").addEventListener("change", (e) => {
    document.body.classList.toggle("reduced", e.target.checked);
    if (window.Scene3D) window.Scene3D.setIntensity(e.target.checked ? 0.08 : Number(optIntensity.value) / 100);
  });
  $("opt-history").addEventListener("change", (e) => {
    if (e.target.checked) persistArchive();
    else { try { localStorage.removeItem(ARCH_KEY); } catch (err) {} }
  });
  $("clear-history").addEventListener("click", () => {
    archive = archive.filter((c) => c.sample);
    try { localStorage.removeItem(ARCH_KEY); } catch (e) {}
    renderArchive(); toast("History cleared.");
  });

  // =====================================================================
  // helpers
  // =====================================================================
  function fmtDate(d) {
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const pad = (n) => (n < 10 ? "0" + n : "" + n);
    return pad(d.getDate()) + " " + months[d.getMonth()] + " " + d.getFullYear() + ", " + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }
  let toastTimer = 0;
  function toast(msg) {
    let el = document.querySelector(".toast");
    if (!el) { el = document.createElement("div"); el.className = "toast"; document.body.appendChild(el); }
    el.textContent = msg; el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (el.hidden = true), 3200);
  }

  // =====================================================================
  // SHOWCASE MODE — your images ARE the screens, in an aspect-locked stage,
  // with real live overlays (textarea, button, pipeline pulse). The dashboard
  // textarea + button run a REAL /analyze; the verdict picks the results image.
  // Set SHOWCASE = false to return to the plain live functional app.
  // =====================================================================
  const SHOWCASE = false;
  const SC_IMG = {
    landing: ["assets/bg-landing.jpg", 836 / 313],
    dashboard: ["assets/bg-dashboard.jpg", 836 / 313],
    processing: ["assets/bg-processing.jpg", 836 / 314],
    archive: ["assets/bg-archive.jpg", 836 / 314],
    settings: ["assets/bg-settings.jpg", 836 / 314],
    about: ["assets/bg-landing.jpg", 836 / 313],
  };
  const SC_RESULT = {
    scam: ["assets/bg-results-scam.jpg", 836 / 314],
    safe: ["assets/bg-results-safe.jpg", 1672 / 941],
    unsure: ["assets/bg-results-unsure.jpg", 1672 / 941],
  };
  const SC_FLOW = { landing: "dashboard", dashboard: "processing", processing: "results", results: "dashboard", archive: "dashboard", settings: "dashboard", about: "dashboard" };
  let scCurrent = "landing", scTimer = 0, scResultKind = "scam";

  function scGo(name, kind) {
    scCurrent = name;
    const st = $("sc-stage");
    let img, ar;
    if (name === "results") { const r = SC_RESULT[kind || scResultKind] || SC_RESULT.scam; img = r[0]; ar = r[1]; scResultKind = kind || scResultKind; }
    else { const m = SC_IMG[name] || SC_IMG.landing; img = m[0]; ar = m[1]; }
    st.style.setProperty("--sc-ar", ar);
    st.style.backgroundImage = "url('" + img + "')";
    st.querySelectorAll(".ov").forEach((o) => o.classList.toggle("show", o.dataset.ov === name));
    document.body.classList.toggle("scanning", name === "processing");
  }

  function scRun() {
    const txt = ($("sc-text").value || "").trim();
    scGo("processing");
    const finish = (k) => { clearTimeout(scTimer); scTimer = setTimeout(() => { document.body.classList.remove("scanning"); scGo("results", k); }, 3000); };
    if (!txt) return finish("scam"); // nothing typed -> demo scam
    const data = new FormData(); data.append("text", txt);
    fetch("/analyze", { method: "POST", body: data })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((res) => { const d = res.decision; finish(d === "benign" ? "safe" : (d === "scam" || d === "suspicious") ? "scam" : "unsure"); })
      .catch(() => finish("scam")); // API offline -> demo scam
  }

  function scAdvance() {
    if (scCurrent === "dashboard") { scRun(); return; }
    scGo(SC_FLOW[scCurrent] || "dashboard");
  }

  if (SHOWCASE) {
    document.body.classList.add("showcase");
    $("sc-stage").addEventListener("click", (e) => {
      if (e.target.tagName === "TEXTAREA") return;
      const sc = e.target.closest("[data-sc]");
      if (sc) { e.stopPropagation(); if (sc.dataset.sc === "run") scRun(); else if (sc.dataset.sc === "toDash") scGo("dashboard"); return; }
      const go = e.target.closest("[data-go]");
      if (go) { e.stopPropagation(); scGo(go.dataset.go); return; }
      scAdvance();
    });
    document.addEventListener("keydown", (e) => {
      const k = (e.key || "").toLowerCase();
      if (document.activeElement && document.activeElement.id === "sc-text") {
        if (k === "enter" && !e.shiftKey) { e.preventDefault(); scRun(); }
        return;
      }
      if (k === "1") scGo("results", "scam");
      else if (k === "2") scGo("results", "safe");
      else if (k === "a") scGo("archive");
      else if (k === "s") scGo("settings");
      else if (k === "h") scGo("landing");
    });
  }

  // ---- hash deep-links (handy for kiosks / sharing a screen) ----
  function fromHash() {
    const h = (location.hash || "").replace("#", "");
    if (h === "demo") { loadScenario("scam"); return; }
    if ($("s-" + h)) { showScreen(h); return; }
    showScreen("landing"); // default: also sets the landing background on first load
  }
  window.addEventListener("hashchange", fromHash);

  // init
  loadArchive();
  applyIntensity();
  if (SHOWCASE) {
    const h = (location.hash || "").replace("#", "");
    if (h === "scam" || h === "safe" || h === "unsure") scGo("results", h);
    else if (SC_IMG[h]) scGo(h);
    else scGo("landing");
  } else fromHash();
})();
