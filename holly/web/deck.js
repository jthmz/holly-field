/* Holly Field — command deck client. Served same-origin under a strict CSP. */
"use strict";
(() => {
const TOKEN = document.body.dataset.token;
const VERSION = document.body.dataset.version || "2.0";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (t, cls, txt) => { const e = document.createElement(t); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };

const api = (path, opts = {}) => {
  const url = path + (path.includes("?") ? "&" : "?") + "t=" + encodeURIComponent(TOKEN);
  return fetch(url, { ...opts, headers: { "X-Holly-Token": TOKEN, ...(opts.headers || {}) } });
};

const MODULES = [
  { id: "discover", name: "Discovery", desc: "Find live hosts (ARP, nmap, mDNS, TCP sweep)", locked: true, on: true },
  { id: "enumerate", name: "Enumeration", desc: "Port + service/version scan", on: true },
  { id: "fingerprint", name: "Fingerprint", desc: "HTTP titles, TLS certs, web tech", on: true },
  { id: "assess", name: "Assessment", desc: "Rank exposure, weak protocols, stale versions", on: true },
  { id: "credentials", name: "Default creds", desc: "Try known default password pairs", gated: true, on: false },
  { id: "capture", name: "Packet capture", desc: "Passive tcpdump on the segment (root)", gated: true, on: false },
];

const state = {
  hosts: new Map(), findings: [], counts: {}, intensity: "normal",
  ports: "top", profiles: {}, running: false, es: null, t0: 0, raf: 0,
};

/* ---------------- Holly, the hunting companion ---------------- */
const SEV_XP = { critical: 25, high: 12, medium: 5, low: 2, info: 1 };
const holly = {
  xp: 0, trophies: 0, streak: 0, lastHostSay: 0, mood: "idle",
  LINES: {
    enter: ["On the hunt. Let's see what's on this wire.", "Scope armed. Tracking live hosts now.",
            "Eyes open. I'll flag anything that shouldn't be exposed."],
    host: ["New host on the wire — tagging it.", "Got one. Adding it to the map.",
           "Another box lights up.", "Live host found. Sniffing its ports."],
    low: ["Noted. Minor, but it goes in the file.", "Small one. Logged."],
    medium: ["That's worth a look. Flagged.", "Medium exposure — on the board."],
    high: ["Now we're talking. High-severity find.", "Nice catch. That's a real exposure.",
           "High-sev. That's a trophy."],
    critical: ["Critical exposure. This one's a trophy. 🏆", "Jackpot — critical finding.",
               "That's a legendary. Someone left the door wide open."],
    doneHits: ["Sweep complete. Trophies are on the board.", "Done. Not a bad haul.",
               "That's a wrap — check the trophy case."],
    doneClean: ["Sweep complete. Clean in scope — nice and quiet.", "All done. Nothing alarming this pass."],
    levelup: ["Level up. We're getting good at this.", "Ding — new level."],
  },
};
const pick = (a) => a[(Math.random() * a.length) | 0];

function hollySay(text, mood) {
  const v = $("#holly-voice"); if (v && text) v.textContent = text;
  if (mood) hollyMood(mood);
}
function hollyMood(mood) {
  holly.mood = mood;
  const c = $("#companion"); if (c) c.dataset.mood = mood;
  const m = $("#holly-mood");
  if (m) m.textContent = { idle: "standing by", hunting: "on the hunt",
    alert: "exposure found", triumph: "trophy secured" }[mood] || mood;
}
function hollyLevel() { return 1 + Math.floor(Math.sqrt(holly.xp / 8)); }
function hollyEnter() { holly.xp = 0; holly.trophies = 0; holly.streak = 0; hollySay(pick(holly.LINES.enter), "hunting"); hollyRenderXp(); }
function hollyHost() {
  const now = performance.now();
  hollyMood(holly.mood === "alert" ? "alert" : "hunting");
  if (now - holly.lastHostSay > 3500) { holly.lastHostSay = now; hollySay(pick(holly.LINES.host)); }
}
function hollyFinding(d) {
  const before = hollyLevel();
  holly.xp += SEV_XP[d.severity] || 1;
  const sev = d.severity;
  if (sev === "high" || sev === "critical") {
    holly.trophies++; holly.streak++;
    addTrophy(d);
    hollySay(pick(holly.LINES[sev]), sev === "critical" ? "triumph" : "alert");
    const s = $("#op-streak"); if (s && holly.streak > 1) { s.hidden = false; $("#op-streak-n").textContent = holly.streak; }
  } else if (sev === "medium") {
    hollySay(pick(holly.LINES.medium));
  }
  if (hollyLevel() > before) setTimeout(() => hollySay(pick(holly.LINES.levelup)), 900);
  hollyRenderXp();
}
function hollyDone() {
  if (holly.trophies > 0) hollySay(pick(holly.LINES.doneHits), "triumph");
  else hollySay(pick(holly.LINES.doneClean), "idle");
}
function hollyRenderXp() {
  const lvl = hollyLevel();
  const cur = 8 * (lvl - 1) * (lvl - 1), next = 8 * lvl * lvl;
  const pct = Math.max(0, Math.min(100, ((holly.xp - cur) / (next - cur)) * 100));
  $("#op-level").textContent = lvl;
  $("#op-trophies").textContent = holly.trophies;
  $("#xp-bar").style.width = pct + "%";
  $("#xp-text").textContent = holly.xp + " XP · " + (next - holly.xp) + " to next";
}
const RARITY = { critical: "legendary", high: "epic", medium: "rare", low: "common", info: "common" };
function addTrophy(d) {
  const shelf = $("#trophies"); if (!shelf) return;
  const card = el("div", "trophy " + (RARITY[d.severity] || "common"));
  card.append(el("span", "tr-rib", (RARITY[d.severity] || "").toUpperCase()));
  card.append(el("div", "tr-title", d.title || "Finding"));
  card.append(el("div", "tr-tgt", d.target || ""));
  shelf.prepend(card);
  card.animate([{ transform: "scale(.6)", opacity: 0 }, { transform: "scale(1)", opacity: 1 }], { duration: 420, easing: "cubic-bezier(.2,1.4,.4,1)" });
  while (shelf.childElementCount > 24) shelf.lastChild.remove();
}

/* ---------------- boot ---------------- */
$("#ver").textContent = VERSION;
buildModules();
initRain();
Promise.all([loadTools(), loadLocalnets()]).then(resumeIfRunning);

$("#arm-form").addEventListener("submit", onLaunch);
$("#cancel").addEventListener("click", () => api("/api/cancel", { method: "POST", body: "{}" }));
$("#authorized").addEventListener("change", validate);
$("#terminals-hint").addEventListener("click", () => {
  alert("Explode into terminals from the shell:\n\n  holly scan --targets auto --terminals 6\n\nEach stage opens its own live terminal window while this deck shows the map.");
});
$$("#portset button").forEach(b => b.addEventListener("click", () => {
  $$("#portset button").forEach(x => x.classList.remove("on")); b.classList.add("on"); state.ports = b.dataset.ports;
}));

async function loadTools() {
  try {
    const d = await (await api("/api/tools")).json();
    state.profiles = d.profiles || {};
    buildIntensity(d.profiles);
    const priv = $("#priv");
    priv.textContent = d.privileged ? "ROOT" : "USER";
    priv.className = "priv " + (d.privileged ? "root" : "user");
    const ul = $("#tools"); ul.innerHTML = "";
    (d.tools || []).forEach(t => {
      const li = el("li");
      const st = el("span", "st " + (t.present ? "on" : "off"), t.present ? "●" : "○");
      li.append(st, el("span", "nm", t.name), el("span", "pp", t.purpose + (t.version ? " — " + t.version : "")));
      ul.append(li);
    });
  } catch (e) { /* offline fallback */ buildIntensity({}); }
}

async function loadLocalnets() {
  try {
    const d = await (await api("/api/localnets")).json();
    const nets = d.networks || [];
    if (nets.length) {
      $("#targets").value = "auto";
      $("#localnet-hint").textContent = "auto → " + nets.join("  ");
    }
  } catch (e) {}
}

async function resumeIfRunning() {
  try {
    const s = await (await api("/api/state")).json();
    if (!s.idle) { enterDeck(); hydrate(s); if (s.busy) openStream(); else finishUi(s); }
  } catch (e) {}
}

/* ---------------- arm UI builders ---------------- */
function buildIntensity(profiles) {
  const names = ["stealth", "normal", "aggressive", "insane"];
  const wrap = $("#intensity"); wrap.innerHTML = "";
  names.forEach(n => {
    const p = profiles[n] || {};
    const b = el("button", (p.warn ? "warn " : "") + (n === "normal" ? "on" : ""), n.toUpperCase());
    b.type = "button"; b.dataset.i = n; b.dataset.blurb = p.blurb || "";
    b.addEventListener("click", () => {
      $$("#intensity button").forEach(x => x.classList.remove("on")); b.classList.add("on");
      state.intensity = n; $("#intensity-blurb").textContent = (p.warn ? "⚠ " : "") + (p.blurb || "");
    });
    wrap.append(b);
  });
  $("#intensity-blurb").textContent = (profiles.normal && profiles.normal.blurb) || "";
}

function buildModules() {
  const wrap = $("#modules"); wrap.innerHTML = "";
  MODULES.forEach(m => {
    const tile = el("label", "modtile" + (m.gated ? " gated" : "") + (m.on ? " on" : ""));
    const cb = el("input"); cb.type = "checkbox"; cb.checked = m.on; cb.dataset.id = m.id; cb.disabled = !!m.locked;
    const box = el("div");
    const title = el("div", "mt", m.name + (m.gated ? "  " : ""));
    if (m.gated) title.append(el("span", "lock", "GATED"));
    box.append(title, el("div", "md", m.desc));
    tile.append(cb, box);
    cb.addEventListener("change", () => {
      tile.classList.toggle("on", cb.checked);
      if (m.gated && cb.checked) tile.animate([{ boxShadow: "0 0 0 2px var(--amber)" }, { boxShadow: "none" }], 500);
    });
    wrap.append(tile);
  });
}

function validate() { $("#launch").disabled = false; }

/* ---------------- launch ---------------- */
async function onLaunch(e) {
  e.preventDefault();
  const err = $("#arm-error"); err.textContent = "";
  const modules = $$("#modules input").filter(c => c.checked).map(c => c.dataset.id);
  const params = {
    operator: $("#operator").value.trim(),
    reference: $("#reference").value.trim(),
    targets: $("#targets").value.trim(),
    excludes: $("#excludes").value.trim(),
    intensity: state.intensity, ports: state.ports, modules,
    authorized: $("#authorized").checked,
    allow_public: $("#allow_public") ? $("#allow_public").checked : false,
    // Never auto-bypass the host cap from the UI. If the scope exceeds
    // DEFAULT_HOST_CAP the server returns an error we surface in #arm-error,
    // matching the guardrail the CLI enforces.
    allow_large: false,
  };
  if (!params.authorized) { err.textContent = "Tick the authorization box — Holly will not run without it."; return; }
  $("#launch").disabled = true; $("#launch").textContent = "◢ ARMING… ◣";
  try {
    const r = await (await api("/api/start", { method: "POST", body: JSON.stringify(params) })).json();
    if (!r.ok) { err.textContent = r.error || "Could not start."; resetLaunch(); return; }
    enterDeck();
    $("#run-intensity").textContent = (r.profile || params.intensity).toUpperCase();
    openStream();
  } catch (ex) { err.textContent = "Request failed: " + ex.message; resetLaunch(); }
}
function resetLaunch() { $("#launch").disabled = false; $("#launch").textContent = "◢ LAUNCH ASSESSMENT ◣"; }

function enterDeck() {
  $("#arm").hidden = true; $("#deck").hidden = false;
  state.running = true; state.t0 = performance.now();
  tickClock(); startMap(); hollyEnter();
}

/* ---------------- event stream ---------------- */
function openStream() {
  if (state.es) state.es.close();
  const es = new EventSource("/api/stream?t=" + encodeURIComponent(TOKEN));
  state.es = es;
  es.onmessage = (m) => { try { handle(JSON.parse(m.data)); } catch (e) {} };
  es.onerror = () => { /* server closes after report; keep UI as-is */ };
}

function handle(ev) {
  switch (ev.kind) {
    case "host": addHost(ev.data); break;
    case "service": addService(ev.data); break;
    case "finding": addFinding(ev.data); break;
    case "fingerprint": pushStream(ev); break;
    case "progress": setProgress(ev.data); pushStream(ev, true); break;
    case "stage": setStage(ev); break;
    case "capture": pushStream(ev); break;
    case "done": onDone(ev); break;
    case "report": onReport(ev); break;
    default: pushStream(ev);
  }
  if (["host", "service", "finding"].includes(ev.kind)) pushStream(ev);
  updateCounters();
}

function addHost(d) {
  if (!state.hosts.has(d.ip)) {
    state.hosts.set(d.ip, { ...d, services: new Map(), sev: "info", added: performance.now() });
    mapPing(d.ip); hollyHost();
  } else Object.assign(state.hosts.get(d.ip), d);
  renderTable();
}
function addService(d) {
  const h = state.hosts.get(d.ip) || { ip: d.ip, services: new Map(), sev: "info" };
  if (!state.hosts.has(d.ip)) state.hosts.set(d.ip, h);
  h.services.set(d.port, d);
  renderTable();
}
function addFinding(d) {
  state.findings.push(d);
  const h = state.hosts.get(d.ip);
  if (h && sevRank(d.severity) > sevRank(h.sev)) h.sev = d.severity;
  renderFinding(d);
  hollyFinding(d);
}

const SEVS = ["info", "low", "medium", "high", "critical"];
const sevRank = (s) => SEVS.indexOf(s);

function updateCounters() {
  let s = 0; state.hosts.forEach(h => s += h.services.size);
  $("#c-hosts").textContent = state.hosts.size;
  $("#c-services").textContent = s;
  $("#c-findings").textContent = state.findings.length;
  const by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  state.findings.forEach(f => by[f.severity] = (by[f.severity] || 0) + 1);
  const wrap = $("#sevchips"); wrap.innerHTML = "";
  ["critical", "high", "medium", "low", "info"].forEach(sv => {
    if (!by[sv]) return;
    const c = el("span", "sevchip " + sv, sv.toUpperCase());
    c.append(el("b", null, by[sv])); wrap.append(c);
  });
  $("#map-count").textContent = state.hosts.size + " hosts";
}

function setProgress(d) {
  const pct = Math.round((d.fraction || 0) * 100);
  $("#progress-bar").style.width = pct + "%";
  $("#progress-text").textContent = (d.done || 0) + " / " + (d.total || 0) + " hosts · " + pct + "%";
}

function setStage(ev) {
  const wrap = $("#stages");
  let chip = $("#stage-" + ev.stage);
  if (!chip) { chip = el("span", "stage"); chip.id = "stage-" + ev.stage; chip.dataset.s = ev.stage; wrap.append(chip); }
  chip.className = "stage " + (ev.message || "");
  chip.textContent = ev.stage.toUpperCase() + " · " + (ev.message || "");
  if (ev.data && ev.data.profile) $("#run-id").textContent = "RUN " + (state.runId || "");
  if (ev.stage === "run" && ev.data && ev.data.scope) {
    state.runId = ev.data.scope.run_id || state.runId;
  }
  $("#run-state").textContent = "SCANNING";
  $("#run-dot").className = "dot";
}

function pushStream(ev, replace) {
  const box = $("#stream");
  if (replace && box.lastChild && box.lastChild.dataset && box.lastChild.dataset.p) box.lastChild.remove();
  const ln = el("div", "ln " + (ev.level || "info"));
  ln.append(el("span", "t", "+" + (ev.ts || 0).toFixed(1)), el("span", "m", ev.message || ""));
  if (replace) ln.dataset.p = "1";
  box.append(ln);
  while (box.childElementCount > 400) box.firstChild.remove();
  box.scrollTop = box.scrollHeight;
}

function renderFinding(d) {
  const box = $("#findings");
  const c = el("div", "fcard " + d.severity);
  const head = el("div", "ft");
  head.append(el("span", "sv", d.severity.toUpperCase()), el("span", "fh", d.title), el("span", "fg", d.target || ""));
  c.append(head, el("div", "fd", d.detail || ""));
  // keep sorted by severity: prepend if more severe than first
  const first = box.firstChild;
  if (first && first.__sev != null && sevRank(d.severity) > first.__sev) box.prepend(c);
  else box.append(c);
  c.__sev = sevRank(d.severity);
  box.scrollTop = 0;
}

function renderTable() {
  const box = $("#hosttable");
  const rows = [...state.hosts.values()].sort((a, b) => ipKey(a.ip) - ipKey(b.ip));
  const t = el("table", "ht");
  t.innerHTML = "<thead><tr><th>Host</th><th>Name</th><th>Via</th><th>Open services</th></tr></thead>";
  const tb = el("tbody");
  rows.forEach(h => {
    const tr = el("tr", sevRank(h.sev) >= 3 ? "hirisk" : "");
    const svc = [...h.services.values()].sort((a, b) => a.port - b.port)
      .map(s => s.port + (s.name ? "/" + s.name : "")).join("  ");
    tr.append(td("ip", h.ip), td("", h.hostname || ""), td("", h.via || ""), td("sv", svc || "—"));
    tb.append(tr);
  });
  t.append(tb); box.innerHTML = ""; box.append(t);
}
const td = (cls, txt) => { const d = el("td", cls, txt); return d; };
const ipKey = (ip) => ip.split(".").reduce((a, o) => a * 256 + (+o || 0), 0);

function hydrate(s) {
  (s.hosts || []).forEach(addHost);
  (s.services || []).forEach(addService);
  (s.findings || []).forEach(addFinding);
  updateCounters();
}

function onDone(ev) {
  state.running = false;
  $("#run-state").textContent = "COMPLETE";
  $("#run-dot").className = "dot done";
  $("#progress-bar").style.width = "100%";
  const c = ev.data && ev.data.counts || {};
  $("#progress-text").textContent = "done · " + (ev.data && ev.data.elapsed || 0) + "s";
  pushStream(ev);
  hollyDone();
}
function onReport(ev) {
  const paths = ev.data && ev.data.paths || {};
  const a = $("#open-report"); a.href = "/api/report?t=" + encodeURIComponent(TOKEN);
  a.target = "_blank"; a.hidden = false;
  pushStream({ ...ev, message: "Report ready → " + (paths.html || "") });
  if (state.es) state.es.close();
}
function finishUi(s) {
  if (s.report) { const a = $("#open-report"); a.href = "/api/report?t=" + encodeURIComponent(TOKEN); a.hidden = false; a.target = "_blank"; }
  $("#run-state").textContent = "COMPLETE"; $("#run-dot").className = "dot done";
}

/* ---------------- clock ---------------- */
function tickClock() {
  if (!state.running) return;
  $("#clock").textContent = ((performance.now() - state.t0) / 1000).toFixed(1) + "s";
  requestAnimationFrame(tickClock);
}

/* ---------------- network map ---------------- */
let mapCtx, mapCanvas, pings = [];
function startMap() {
  mapCanvas = $("#map"); mapCtx = mapCanvas.getContext("2d");
  const ro = () => { const r = mapCanvas.parentElement.getBoundingClientRect(); mapCanvas.width = r.width * devicePixelRatio; mapCanvas.height = (r.height - 34) * devicePixelRatio; };
  ro(); window.addEventListener("resize", ro);
  drawMap();
}
function mapPing(ip) { pings.push({ ip, r: 0, t: performance.now() }); }
function startMapFrame() {}
function drawMap() {
  if (!mapCtx) return;
  const w = mapCanvas.width, h = mapCanvas.height, cx = w / 2, cy = h / 2;
  const now = performance.now();
  mapCtx.clearRect(0, 0, w, h);
  // radial grid
  mapCtx.strokeStyle = "rgba(40,110,88,.18)"; mapCtx.lineWidth = devicePixelRatio;
  for (let i = 1; i <= 4; i++) { mapCtx.beginPath(); mapCtx.arc(cx, cy, Math.min(w, h) / 2 * i / 4.4, 0, 7); mapCtx.stroke(); }
  const hosts = [...state.hosts.values()];
  const R = Math.min(w, h) / 2 - 30 * devicePixelRatio;
  const col = { critical: "#ff5c7a", high: "#ff9f45", medium: "#ffd24a", low: "#58e6ff", info: "#5cffb0" };
  hosts.forEach((hh, i) => {
    const a = (i / Math.max(1, hosts.length)) * Math.PI * 2 - Math.PI / 2;
    const age = Math.min(1, (now - (hh.added || now)) / 600);
    const rr = R * age;
    const x = cx + Math.cos(a) * rr, y = cy + Math.sin(a) * rr;
    hh._x = x; hh._y = y;
    mapCtx.strokeStyle = "rgba(90,200,150,.22)"; mapCtx.beginPath(); mapCtx.moveTo(cx, cy); mapCtx.lineTo(x, y); mapCtx.stroke();
    const c = col[hh.sev] || "#5cffb0";
    const size = (5 + Math.min(10, hh.services.size * 1.4)) * devicePixelRatio * (0.6 + 0.4 * age);
    mapCtx.fillStyle = c; mapCtx.shadowColor = c; mapCtx.shadowBlur = 12 * devicePixelRatio;
    mapCtx.beginPath(); mapCtx.arc(x, y, size, 0, 7); mapCtx.fill(); mapCtx.shadowBlur = 0;
    if (hosts.length <= 48) {
      mapCtx.fillStyle = "rgba(200,240,220,.7)"; mapCtx.font = (10 * devicePixelRatio) + "px monospace";
      mapCtx.fillText(hh.ip.split(".").slice(-1)[0], x + size + 3 * devicePixelRatio, y + 3 * devicePixelRatio);
    }
  });
  // center node
  mapCtx.fillStyle = "#58e6ff"; mapCtx.shadowColor = "#58e6ff"; mapCtx.shadowBlur = 18 * devicePixelRatio;
  mapCtx.beginPath(); mapCtx.arc(cx, cy, 8 * devicePixelRatio, 0, 7); mapCtx.fill(); mapCtx.shadowBlur = 0;
  // pings
  pings = pings.filter(p => now - p.t < 900);
  pings.forEach(p => {
    const hh = state.hosts.get(p.ip); if (!hh || hh._x == null) return;
    const k = (now - p.t) / 900;
    mapCtx.strokeStyle = `rgba(92,255,176,${(1 - k) * .8})`; mapCtx.lineWidth = 2 * devicePixelRatio;
    mapCtx.beginPath(); mapCtx.arc(hh._x, hh._y, 6 * devicePixelRatio + k * 26 * devicePixelRatio, 0, 7); mapCtx.stroke();
  });
  state.raf = requestAnimationFrame(drawMap);
}

/* ---------------- matrix rain ---------------- */
function initRain() {
  const cv = $("#rain"), ctx = cv.getContext("2d");
  const chars = "01ｱｲｳｴｵｶｷｸｹｺｻｼｽ0123456789ABCDEF░▒".split("");
  let cols, drops, fontSize = 14;
  function size() { cv.width = innerWidth; cv.height = innerHeight; cols = Math.floor(cv.width / fontSize); drops = Array(cols).fill(0).map(() => Math.random() * -50); }
  size(); addEventListener("resize", size);
  (function tick() {
    ctx.fillStyle = "rgba(5,16,10,.08)"; ctx.fillRect(0, 0, cv.width, cv.height);
    ctx.font = fontSize + "px monospace";
    for (let i = 0; i < cols; i++) {
      ctx.fillStyle = Math.random() < .02 ? "#aeffd9" : "#1f8f63";
      ctx.fillText(chars[Math.floor(Math.random() * chars.length)], i * fontSize, drops[i] * fontSize);
      if (drops[i] * fontSize > cv.height && Math.random() > .975) drops[i] = 0;
      drops[i] += 0.5;
    }
    requestAnimationFrame(tick);
  })();
}
})();
