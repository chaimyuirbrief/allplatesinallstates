import { STATES, BY_ABBR, TOTAL } from "./states.js";
import { normalize, merge } from "./merge.js";
import { APP_VERSION } from "./version.js";
import { computeStats, detailedStats, bonusStats, TIERS, BADGES } from "./stats.js";
import { loadGeo, stateAt } from "./geo.js";
import { parse as parseSpeech, listen, say, voiceSupported } from "./voice.js";
import { passkeySupported, createPasskey, getPasskey, cancelled } from "./passkey.js";
import { ANDROID_APK } from "./android-app.js";

const TZ = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
const statsNow = () => computeStats(data, TZ);

/* ------------------------------------------------------------------ *
 * Storage: see merge.js for the document shape.
 * ------------------------------------------------------------------ */
const KEY = "allplates.v1";

function load() {
  try { return normalize(JSON.parse(localStorage.getItem(KEY))); } catch { return normalize(null); }
}
function save({ sync = true } = {}) {
  localStorage.setItem(KEY, JSON.stringify(data));
  if (sync) scheduleSync();
}

let data = load();
if (!data.current) data.current = guessState();

// Mark (t = spotted time) or un-mark (t = 0) one pair, recording when it changed.
function setPair(where, plate, t) {
  const now = Date.now();
  if (t) (data.seen[where] ||= {})[plate] = t;
  else if (data.seen[where]) {
    delete data.seen[where][plate];
    if (!Object.keys(data.seen[where]).length) delete data.seen[where];
  }
  (data.mod[where] ||= {})[plate] = Math.max(now, (data.mod[where]?.[plate] || 0) + 1);
}
// Replace every pair in one state (or all states) with a snapshot, recording each change.
function setState(where, plates) {
  const all = new Set([...Object.keys(data.seen[where] || {}), ...Object.keys(plates || {})]);
  for (const p of all) setPair(where, p, plates?.[p] || 0);
}

// Bonus reports: a vehicle with no tag, a state's temporary tag, or a U.S. government
// plate. They never touch
// the board, XP, streaks or leaderboards (see merge.js and bonusStats in stats.js).
const newId = () => (crypto.randomUUID?.() || Math.random().toString(16).slice(2) + Date.now().toString(16)).replace(/[^a-z0-9]/gi, "").slice(0, 12);
function addBonus(k, p, w, t = Date.now()) {
  const id = newId();
  data.bonus[id] = { k, t, ...(k === "temp" ? { p } : {}), ...(w ? { w } : {}) };
  return id;
}
function removeBonus(id) {
  const e = data.bonus[id];
  if (e && !e.x) e.x = Math.max(Date.now(), e.t + 1);
}
// Undo a removal with a fresh copy, so a removal already synced elsewhere can't win.
const restoreBonus = (e) => addBonus(e.k, e.p, e.w, e.t);
const bonusName = (e) => (e.k === "none" ? "No-tag vehicle" : e.k === "gov" ? "U.S. government plate" : `${BY_ABBR[e.p].n} temp tag`);
const BONUS_BTN = { none: "#bonusNone", temp: "#bonusTemp", gov: "#bonusGov" };

// Ask the browser to keep our data even under storage pressure (iOS evicts otherwise).
// Only in the installed app: in a browser tab, Firefox turns this into a pop-up on page load.
if (matchMedia("(display-mode: standalone)").matches || navigator.standalone)
  navigator.storage?.persisted?.().then((yes) => yes || navigator.storage.persist()).catch(() => {});

/* ------------------------------------------------------------------ */
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

const countIn = (where) => Object.keys(data.seen[where] || {}).length;
const isSeen = (where, plate) => !!data.seen[where]?.[plate];

let filter = "all";
let sort = "alpha";
let query = "";

/* ---------- Spot view ---------- */
const locSelect = $("#locSelect");
locSelect.innerHTML = STATES.map((s) => `<option value="${s.a}">${s.n}</option>`).join("");

locSelect.addEventListener("change", () => {
  data.current = locSelect.value;
  data.currentAt = Date.now();
  save();
  renderSpot();
  if (geoWatch != null) {
    stopGeo();
    showToast("Location paused while you choose. Tap 📍 to turn it back on.");
  }
});

const grid = $("#plateGrid");
grid.innerHTML = STATES.map(
  (s) => `
  <button class="plate" data-a="${s.a}" style="--c:${s.c}" aria-pressed="false" aria-label="${s.n} plate">
    <span class="band">${s.n}</span>
    <span class="bolt l"></span><span class="bolt r"></span>
    <span class="abbr">${s.a}</span>
    <span class="when"></span>
  </button>`
).join("");

grid.addEventListener("click", (e) => {
  const btn = e.target.closest(".plate");
  if (!btn) return;
  toggle(data.current, btn.dataset.a, btn);
});

function toggle(where, plate, btn) {
  const was = isSeen(where, plate);
  const before = countIn(where);
  const s0 = statsNow();
  if (was) {
    const t = data.seen[where][plate];
    setPair(where, plate, 0);
    showToast(`${BY_ABBR[plate].n} removed`, () => { setPair(where, plate, t); save(); renderAll(); });
  } else {
    setPair(where, plate, Date.now());
    navigator.vibrate?.(15);
    const s1 = statsNow();
    let extra = ` · +10 XP`;
    if (!s0.doneToday && s1.doneToday && s1.streak > 0) extra = ` · 🔥 ${s1.streak}-day streak!`;
    const newBadges = s1.badges.filter((b) => !s0.badges.includes(b));
    if (newBadges.length) extra = ` · ${BADGE_BY[newBadges[0]].icon} Badge: ${BADGE_BY[newBadges[0]].name}`;
    showToast(`${BY_ABBR[plate].n} spotted in ${BY_ABBR[where].a}${extra}`, () => { setPair(where, plate, 0); save(); renderAll(); });
    if (s1.tier.id !== s0.tier.id && before !== TOTAL - 1) setTimeout(() => celebrateTier(s1.tier), 350);
  }
  save();
  renderSpot();
  if (btn && !was) { btn.classList.remove("pop"); void btn.offsetWidth; btn.classList.add("pop"); }
  if (!was && before === TOTAL - 1) celebrate(where);
}

$("#search").addEventListener("input", (e) => { query = e.target.value.trim().toLowerCase(); applyFilter(); });
$$("[data-filter]").forEach((b) =>
  b.addEventListener("click", () => {
    filter = b.dataset.filter;
    $$("[data-filter]").forEach((x) => x.classList.toggle("on", x === b));
    applyFilter();
  })
);

const fmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });

function renderSpot() {
  renderStrip();
  const where = data.current;
  locSelect.value = where;
  const n = countIn(where);
  $("#locCount").textContent = n;
  $("#locLeft").textContent = TOTAL - n;
  $("#locPct").textContent = Math.round((n / TOTAL) * 100) + "%";
  $("#locRing .ring-fg").style.strokeDashoffset = 113.1 * (1 - n / TOTAL);
  $("#locRing").setAttribute("aria-label", `${n} of ${TOTAL} plates seen in ${BY_ABBR[where].n}`);

  for (const btn of grid.children) {
    const a = btn.dataset.a;
    const t = data.seen[where]?.[a];
    btn.classList.toggle("seen", !!t);
    btn.classList.toggle("home", a === where);
    btn.setAttribute("aria-pressed", t ? "true" : "false");
    btn.querySelector(".when").textContent = t ? fmt.format(t) : "";
  }
  applyFilter();
  renderBonusBar();
}

/* ---------- Bonus: no tag / temp tag / U.S. government ---------- */
function renderBonusBar() {
  const b = bonusStats(data);
  $("#bonusNoneN").textContent = b.none;
  $("#bonusTempN").textContent = b.temp;
  $("#bonusGovN").textContent = b.gov;
  $("#bonusNone").setAttribute("aria-label", `Report a vehicle with no tag. ${b.none} so far.`);
  $("#bonusTemp").setAttribute("aria-label", `Report a temporary tag. ${b.temp} so far.`);
  $("#bonusGov").setAttribute("aria-label", `Report a U.S. government plate. ${b.gov} so far.`);
}
const bump = (el) => { el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); };

function logBonus(k, p, where = data.current) {
  const id = addBonus(k, p, where);
  navigator.vibrate?.(15);
  save(); renderAll();
  bump($(BONUS_BTN[k]));
  const e = data.bonus[id];
  showToast(`${bonusName(e)} logged in ${where} · bonus`, () => { removeBonus(id); save(); renderAll(); });
  return id;
}

$("#bonusNone").addEventListener("click", () => logBonus("none"));
$("#bonusGov").addEventListener("click", () => logBonus("gov"));

const tempState = $("#tempState");
tempState.innerHTML = STATES.map((s) => `<option value="${s.a}">${s.n}</option>`).join("");
$("#bonusTemp").addEventListener("click", () => {
  // Most temp tags are local, so start on the state you're in.
  tempState.value = data.current;
  $("#tempWhere").textContent = `Logged as seen while spotting in ${BY_ABBR[data.current].n}.`;
  $("#tempSheet").hidden = false;
  tempState.focus();
});
$("#tempForm").addEventListener("submit", (e) => {
  e.preventDefault();
  $("#tempSheet").hidden = true;
  logBonus("temp", tempState.value);
});

function applyFilter() {
  let shown = 0;
  for (const btn of grid.children) {
    const s = BY_ABBR[btn.dataset.a];
    const seen = btn.classList.contains("seen");
    const okF = filter === "all" || (filter === "seen" ? seen : !seen);
    const okQ = !query || s.n.toLowerCase().includes(query) || s.a.toLowerCase() === query;
    btn.hidden = !(okF && okQ);
    if (!btn.hidden) shown++;
  }
  const msg = $("#emptyMsg");
  msg.hidden = shown > 0;
  if (!shown) {
    msg.textContent =
      filter === "need" && !query ? `Every plate spotted in ${BY_ABBR[data.current].n}. Time to cross a state line!`
      : filter === "seen" && !query ? "Nothing spotted here yet. Eyes on the road (mostly)."
      : "No plates match.";
  }
}

/* ---------- Atlas view ---------- */
$$("[data-sort]").forEach((b) =>
  b.addEventListener("click", () => {
    sort = b.dataset.sort;
    $$("[data-sort]").forEach((x) => x.classList.toggle("on", x === b));
    renderAtlas();
  })
);

function renderAtlas() {
  const ds = detailedStats(data, TZ);
  const pct = ds.pct * 100;
  const pctText = pct === 0 ? "0%" : pct < 1 ? pct.toFixed(2) + "%" : pct < 10 ? pct.toFixed(1) + "%" : Math.round(pct) + "%";
  $("#totalPct").textContent = pctText;
  $("#totalRing .ring-fg").style.strokeDashoffset = 113.1 * (1 - ds.pct);
  $("#totalRing").setAttribute("aria-label", `${pctText} of all 2,500 combinations`);
  $("#statSightings").textContent = ds.combos.toLocaleString();
  $("#heroSub").textContent = `${ds.combosLeft.toLocaleString()} combinations to go · ${ds.statesComplete} of 50 states complete`;
  $("#bigbarFill").style.width = pct + "%";
  const dateF = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" });
  const tiles = [
    [`${ds.statesComplete}/50`, "states completed"],
    [`${ds.statesVisited}/50`, "states you've spotted in"],
    [`${ds.platesCovered}/50`, "different plates found"],
    [`${ds.homePlate}/50`, "home plates (a state's own plate in that state)"],
    [ds.xp.toLocaleString(), "XP"],
    [`${ds.badges.length}/${BADGES.length}`, "badges"],
    [ds.daysActive, "days spotting"],
    [ds.bestDay ? ds.bestDay.count : 0, ds.bestDay ? `best day (${dateF.format(ds.bestDay.day + 12 * 36e5)})` : "best day"],
    [ds.avgPerActiveDay.toFixed(1), "plates per spotting day"],
    [ds.last7, "plates in the last 7 days"],
    [ds.last30, "plates in the last 30 days"],
    [`${ds.streak} / ${ds.best}`, "streak now / best"],
    [ds.etaDays == null ? "—" : ds.etaDays > 3650 ? "10+ yrs" : ds.etaDays > 365 ? (ds.etaDays / 365).toFixed(1) + " yrs" : ds.etaDays + " days", "to all 2,500 at your 30-day pace"],
    [ds.first ? dateF.format(ds.first) : "—", "first sighting"],
  ];
  $("#statGrid").innerHTML = tiles.map(([v, k]) => `<div class="st"><b>${esc(v)}</b><small>${esc(k)}</small></div>`).join("");

  $("#regionBars").innerHTML = Object.entries(ds.regions).map(([name, r]) => `
    <div class="br"><span>${name}</span><span class="track"><span class="fill" style="width:${(r.pct * 100).toFixed(2)}%;display:block"></span></span><span class="pc">${(r.pct * 100).toFixed(1)}%</span></div>`).join("");

  const plateRow = (p, v, sub = "") => `<li><span class="mini" style="--c:${BY_ABBR[p].c}">${p}</span><span>${BY_ABBR[p].n}${sub}</span><span class="v">${v}</span></li>`;
  $("#mostCovered").innerHTML = ds.mostCovered.filter((x) => x.states).map((x) => plateRow(x.plate, `${x.states}/50`)).join("") || `<li class="empty">Spot some plates to see this.</li>`;
  $("#leastCovered").innerHTML = ds.leastCovered.map((x) => plateRow(x.plate, `${x.states}/50`, x.states ? "" : ` <small class="dim">· not seen yet</small>`)).join("");
  $("#rareFinds").innerHTML = ds.rare.map((x) => plateRow(x.plate, `${x.cover}/50`, ` <small class="dim">in ${BY_ABBR[x.where].n} · ${fmt.format(x.t)}</small>`)).join("") || `<li class="empty">No sightings yet.</li>`;

  const bs = bonusStats(data);
  $("#bonusGrid").innerHTML = [
    [bs.none, "vehicles with no tag"],
    [bs.temp, "temp tags"],
    [bs.gov, "U.S. government plates"],
    [`${bs.tempStates.length}/50`, "states' temp tags found"],
  ].map(([v, k]) => `<div class="st"><b>${esc(v)}</b><small>${esc(k)}</small></div>`).join("");
  $("#bonusStates").innerHTML = bs.tempStates.map((x) => plateRow(x.plate, x.count)).join("") || `<li class="empty">No temp tags yet.</li>`;
  const bonusRow = (e) => {
    const icon = e.k === "none" ? `<span class="mini none" aria-hidden="true">🚫</span>`
      : e.k === "gov" ? `<span class="mini gov" aria-hidden="true">🏛️</span>`
      : `<span class="mini" style="--c:${BY_ABBR[e.p].c}">${e.p}</span>`;
    const where = e.w ? ` in ${BY_ABBR[e.w].n}` : "";
    return `<li>${icon}<span>${esc(bonusName(e))} <small class="dim">${esc(where)} · ${fmt.format(e.t)}</small></span><button class="rm" type="button" data-rm="${e.id}" aria-label="Remove ${esc(bonusName(e))}">×</button></li>`;
  };
  $("#bonusRecent").innerHTML = bs.recent.map(bonusRow).join("") || `<li class="empty">Nothing yet. Use the Bonus buttons on Spot.</li>`;

  const histo = (vals, labels) => {
    const max = Math.max(1, ...vals);
    return vals.map((v, i) => `<div class="hb ${v === max && v ? "top" : ""}" title="${labels[i]}: ${v}"><i style="height:${(v / max) * 100}%"></i><span>${labels[i]}</span></div>`).join("");
  };
  $("#weekdayHisto").innerHTML = histo(ds.weekday, ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]);
  $("#hourHisto").innerHTML = histo(ds.hours, Array.from({ length: 24 }, (_, h) => (h % 6 === 0 ? (h === 0 ? "12a" : h === 12 ? "12p" : h < 12 ? h + "a" : h - 12 + "p") : "")));

  const rows = STATES.map((s) => ({ s, n: countIn(s.a) }));
  if (sort === "most") rows.sort((a, b) => b.n - a.n || a.s.n.localeCompare(b.s.n));
  if (sort === "least") rows.sort((a, b) => a.n - b.n || a.s.n.localeCompare(b.s.n));

  $("#atlasList").innerHTML = rows
    .map(
      ({ s, n }) => `
    <li class="${n === TOTAL ? "done" : ""} ${s.a === data.current ? "current" : ""}">
      <button data-go="${s.a}">
        <span class="mini" style="--c:${s.c}">${s.a}</span>
        <span><span class="name">${s.n}</span><div class="bar"><div style="width:${(n / TOTAL) * 100}%"></div></div></span>
        <span class="count">${n === TOTAL ? "★ " : ""}${n}/${TOTAL}</span>
      </button>
    </li>`
    )
    .join("");
}

$("#bonusRecent").addEventListener("click", (e) => {
  const b = e.target.closest("[data-rm]");
  if (!b || !data.bonus[b.dataset.rm]) return;
  const old = { ...data.bonus[b.dataset.rm] };
  removeBonus(b.dataset.rm);
  save(); renderAll();
  showToast(`${bonusName(old)} removed`, () => { restoreBonus(old); save(); renderAll(); });
});

$("#atlasList").addEventListener("click", (e) => {
  const b = e.target.closest("[data-go]");
  if (b) goSpot(b.dataset.go);
});

function goSpot(a) {
  data.current = a;
  data.currentAt = Date.now();
  save();
  renderSpot();
  switchTab("spot");
  window.scrollTo({ top: 0 });
}

/* ---------- Matrix view ---------- */
function renderMatrix() {
  const parts = [`<div class="corner"></div>`];
  for (const s of STATES) parts.push(`<div class="h" title="${s.n} plates">${s.a}</div>`);
  for (const r of STATES) {
    const n = countIn(r.a);
    const done = n === TOTAL;
    parts.push(`<button class="rh ${done ? "done" : ""}" data-go="${r.a}" title="In ${r.n}: ${n}/50">${r.a} <span>${n}</span></button>`);
    for (const c of STATES) {
      const on = isSeen(r.a, c.a);
      parts.push(`<div class="cell${on ? " on" : ""}${on && done ? " rowdone" : ""}${r.a === c.a ? " self" : ""}" title="${c.n} plate in ${r.n}"></div>`);
    }
  }
  $("#matrix").innerHTML = parts.join("");
}
$("#matrix").addEventListener("click", (e) => {
  const b = e.target.closest("[data-go]");
  if (b) goSpot(b.dataset.go);
});

/* ---------- Tabs ---------- */
function switchTab(name) {
  $$(".view").forEach((v) => (v.hidden = v.dataset.view !== name));
  $$("[data-tab]").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
  $("#micBtn").classList.toggle("off-tab", name !== "spot");
  if (name === "atlas") renderAtlas();
  if (name === "matrix") renderMatrix();
  if (name === "community") renderCommunity(true);
  history.replaceState(null, "", name === "spot" ? location.pathname : `#${name}`);
}
$$("[data-tab]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));

function renderAll() {
  renderSpot();
  const active = $$(".view").find((v) => !v.hidden)?.dataset.view;
  if (active === "atlas") renderAtlas();
  if (active === "matrix") renderMatrix();
  if (active === "community") renderCommunity(false);
}

/* ---------- Toast / celebrate ---------- */
let toastTimer, undoFn;
function showToast(msg, undo) {
  $("#toastMsg").textContent = msg;
  undoFn = undo;
  $("#toastUndo").hidden = !undo;
  $("#toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("#toast").hidden = true), 3500);
}
$("#toastUndo").addEventListener("click", () => {
  undoFn?.();
  undoFn = null;
  $("#toast").hidden = true;
});

function celebrate(where) {
  const done = STATES.filter((s) => countIn(s.a) === TOTAL).length;
  $("#celebratePlate").textContent = where;
  $("#celebrateTitle").textContent = done === TOTAL ? "ALL 2,500. Legend." : `${BY_ABBR[where].n} complete!`;
  $("#celebrateText").textContent =
    done === TOTAL
      ? "Every plate, in every state. You did the whole board."
      : `All 50 plates spotted in ${BY_ABBR[where].n}. That's ${done} of 50 states done.`;
  $("#celebrate").hidden = false;
}
$("#celebrateClose").addEventListener("click", () => ($("#celebrate").hidden = true));

/* ---------- Data management ---------- */
$("#exportBtn").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `all-plates-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

$("#importFile").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f) return;
  try {
    const incoming = normalize(JSON.parse(await f.text()));
    const keepBoth = confirm("Merge with your current progress?\n\nOK = merge (keep both)\nCancel = replace current progress with the backup");
    for (const s of STATES) {
      const mine = data.seen[s.a] || {}, theirs = incoming.seen[s.a] || {};
      if (keepBoth) {
        for (const [p, t] of Object.entries(theirs)) if (!mine[p] || t < mine[p]) setPair(s.a, p, t);
      } else setState(s.a, theirs);
    }
    // Bonus reports: add the backup's; replacing also removes the ones it doesn't have.
    const live = (d) => Object.entries(d.bonus).filter(([, e]) => !e.x);
    const sig = (e) => `${e.k}|${e.p || ""}|${e.w || ""}|${e.t}`;
    const mineSigs = new Set(live(data).map(([, e]) => sig(e)));
    const theirSigs = new Set(live(incoming).map(([, e]) => sig(e)));
    if (!keepBoth) for (const [id, e] of live(data)) if (!theirSigs.has(sig(e))) removeBonus(id);
    for (const [, e] of live(incoming)) if (!mineSigs.has(sig(e))) restoreBonus(e);
    save();
    renderAll();
    showToast("Backup imported");
  } catch {
    showToast("That file isn't a valid backup");
  }
});

$("#resetStateBtn").addEventListener("click", () => {
  const w = data.current;
  if (!countIn(w)) return showToast(`Nothing to clear in ${BY_ABBR[w].n}`);
  if (!confirm(`Clear all ${countIn(w)} plates spotted in ${BY_ABBR[w].n}?`)) return;
  const old = { ...data.seen[w] };
  setState(w, {});
  save(); renderAll();
  showToast(`${BY_ABBR[w].n} cleared`, () => { setState(w, old); save(); renderAll(); });
});

$("#resetAllBtn").addEventListener("click", () => {
  if (!confirm("Erase ALL progress in every state? Export a backup first if you might want it.")) return;
  const old = structuredClone(data.seen);
  const oldBonus = Object.entries(data.bonus).filter(([, e]) => !e.x).map(([id, e]) => ({ id, ...e }));
  for (const s of STATES) setState(s.a, {});
  for (const e of oldBonus) removeBonus(e.id);
  save(); renderAll();
  showToast("All progress erased", () => {
    for (const s of STATES) setState(s.a, old[s.a]);
    for (const e of oldBonus) restoreBonus(e);
    save(); renderAll();
  });
});

/* ---------- Install (Android prompt + iOS hint) ---------- */
let deferredPrompt;
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  if (sessionStorage.getItem("allplates.inApp")) return;
  deferredPrompt = e;
  $("#installBtn").hidden = false;
});
$("#installBtn").addEventListener("click", async () => {
  if (deferredPrompt) {
    deferredPrompt.prompt();
    await deferredPrompt.userChoice;
    deferredPrompt = null;
    $("#installBtn").hidden = true;
  } else {
    $("#iosSheet").hidden = false;
  }
});
window.addEventListener("appinstalled", () => ($("#installBtn").hidden = true));

// Inside the Android app (android/, a Trusted Web Activity): no install prompts.
const params = new URLSearchParams(location.search);
if (params.get("source") === "android" || document.referrer.startsWith("android-app://")) {
  sessionStorage.setItem("allplates.inApp", "android");
  if (params.has("source")) { params.delete("source"); history.replaceState(null, "", location.pathname + (params.size ? `?${params}` : "") + location.hash); }
}
const inApp = sessionStorage.getItem("allplates.inApp") === "android";
if (inApp) {
  document.documentElement.classList.add("in-app");
  $("#installSection").hidden = true;
  window.addEventListener("beforeinstallprompt", (e) => e.preventDefault(), { capture: true });
}

const isIOS = /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
if (isIOS && !standalone) {
  $("#installBtn").hidden = false;
  if (!localStorage.getItem("allplates.iosHint")) $("#iosSheet").hidden = false;
}
$("#iosClose").addEventListener("click", () => {
  $("#iosSheet").hidden = true;
  localStorage.setItem("allplates.iosHint", "1");
});

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => navigator.serviceWorker.register("sw.js").catch(() => {}));
}

/* ---------- Helpers ---------- */
function guessState() {
  // Best-effort default from the device time zone; user can change it anytime.
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  const map = {
    "America/New_York": "NY", "America/Chicago": "IL", "America/Denver": "CO", "America/Phoenix": "AZ",
    "America/Los_Angeles": "CA", "America/Anchorage": "AK", "Pacific/Honolulu": "HI", "America/Boise": "ID",
    "America/Detroit": "MI", "America/Indiana/Indianapolis": "IN", "America/Kentucky/Louisville": "KY",
  };
  return map[tz] || "NY";
}

/* ---------- Account + sync ---------- */
let user = null;          // { email } when signed in
let apiUp = false;
let syncTimer = null, syncing = false, syncAgain = false, lastSync = 0;
let pendingEmail = "", codePurpose = "verify";

async function apiCall(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  let j = {};
  try { j = await res.json(); } catch {}
  if (!res.ok && !j.error) j.error = "Something went wrong. Please try again.";
  return { status: res.status, ...j };
}

function scheduleSync(delay = 1200) {
  if (!user) return;
  clearTimeout(syncTimer);
  syncTimer = setTimeout(syncNow, delay);
  setSyncStatus("Saving…");
}

async function syncNow() {
  if (!user) return;
  if (syncing) { syncAgain = true; return; }
  syncing = true;
  try {
    const sent = JSON.stringify(data);
    const r = await apiCall("PUT", "/api/progress", { doc: data, tz: TZ });
    if (r.status === 401) { user = null; renderAccount(); return; }
    if (!r.ok) throw new Error(r.error);
    // Keep any edits made while the request was in flight.
    const changedMeanwhile = JSON.stringify(data) !== sent;
    data = merge(r.doc, data);
    if (!data.current) data.current = guessState();
    save({ sync: false });
    renderAll();
    lastSync = Date.now();
    setSyncStatus("Saved to your account");
    if (changedMeanwhile) scheduleSync(200);
  } catch {
    setSyncStatus(navigator.onLine ? "Couldn't save. Will retry." : "Offline. Will save when you're back online.");
    clearTimeout(syncTimer);
    syncTimer = setTimeout(syncNow, 30000);
  } finally {
    syncing = false;
    if (syncAgain) { syncAgain = false; scheduleSync(200); }
  }
}

function setSyncStatus(t) {
  const el = $("#syncStatus");
  if (el) el.textContent = t;
}

function renderAccount() {
  const chip = $("#accountBtn");
  chip.hidden = !apiUp;
  chip.textContent = user ? "✓ Synced" : "Sign in";
  chip.classList.toggle("signed", !!user);
  $("#acctUnavailable").hidden = apiUp;
  $("#acctSignedIn").hidden = !(apiUp && user);
  $("#acctForm").hidden = !(apiUp && !user) || !$("#acctCode").hidden || !$("#acctMfa").hidden;
  $("#passkeySignIn").hidden = !passkeySupported() || acctMode === "signup";
  if (user) $("#acctEmail").textContent = user.email;
  const staff = user && STAFF_LABEL[myRole];
  $("#acctRole").hidden = !staff;
  if (staff) { $("#acctRole").textContent = STAFF_LABEL[myRole]; $("#acctRole").className = `tag ${myRole}`; }
  $("#adminLinkRow").hidden = !staff;
}
const STAFF_LABEL = { owner: "Owner", superadmin: "Super admin", admin: "Admin", assistant_admin: "Assistant admin" };

function acctMsg(t, bad = true) {
  const el = $("#acctMsg");
  el.textContent = t || "";
  el.classList.toggle("bad", bad);
  el.hidden = !t;
}

function showCodeStep(email, purpose) {
  pendingEmail = email;
  codePurpose = purpose;
  $("#acctForm").hidden = true;
  $("#acctCode").hidden = false;
  $("#codeWhere").textContent = email;
  $("#codeUser").value = email;
  $("#newPwRow").hidden = purpose !== "reset";
  $("#codeInput").value = "";
  $("#codeInput").focus();
}
function hideCodeStep() {
  $("#acctCode").hidden = true;
  renderAccount();
}

async function signedIn(u) {
  stopAutofillPasskey();
  rememberPassword(u.email, pendingPassword);
  pendingPassword = "";
  user = u;
  setAcctMode("login"); // signing out later shows Sign in, not Create account
  myProfile = undefined;
  acctMsg("");
  hideCodeStep();
  renderAccount();
  showToast(`Signed in as ${u.email}`);
  await loadProfile();
  await syncNow();
  await loadSecurity({ nudge: true });
}

function busy(form, on) { form.querySelectorAll("button, input").forEach((el) => (el.disabled = on)); }

/* Sign in / Create account: one purpose at a time, so password managers fill the
 * saved password when signing in and only suggest a new one when signing up. */
let acctMode = "login";
let pendingPassword = ""; // kept in memory until the account is confirmed, to offer saving it
function setAcctMode(mode) {
  acctMode = mode;
  const signup = mode === "signup";
  $$("[data-acct-mode]").forEach((b) => { const on = b.dataset.acctMode === mode; b.classList.toggle("on", on); b.setAttribute("aria-selected", String(on)); });
  $("#acctForm").setAttribute("name", signup ? "signup" : "signin");
  $("#acctForm").setAttribute("action", signup ? "/api/signup" : "/api/login");
  $("#acctPassword").setAttribute("autocomplete", signup ? "new-password" : "current-password");
  $("#acctEmailInput").setAttribute("autocomplete", signup ? "username" : "username webauthn");
  $("#acctSubmit").textContent = signup ? "Create account" : "Sign in";
  $("#acctFormTitle").textContent = signup
    ? "Make a free account to save your progress and use it on every phone and computer you sign in on."
    : "Sign in to save your progress and use it on every phone and computer you sign in on.";
  $("#ageRow").hidden = $("#consentRow").hidden = $("#pwHint").hidden = !signup;
  $("#forgotBtn").hidden = signup;
  $("#passkeySignIn").hidden = !passkeySupported() || signup;
  acctMsg("");
  if (signup) stopAutofillPasskey(); else armAutofillPasskey();
}
$$("[data-acct-mode]").forEach((b) => b.addEventListener("click", () => setAcctMode(b.dataset.acctMode)));

// Offer to save the password in the browser (Chrome and Edge; other browsers save on their own).
function rememberPassword(email, password) {
  if (!email || !password || !window.PasswordCredential) return;
  try { navigator.credentials.store(new PasswordCredential({ id: email, password, name: email })).catch(() => {}); } catch {}
}

// Passkeys in the email field's autofill list (WebAuthn conditional mediation). Armed when the
// field gets focus; a challenge lasts 5 minutes, so it's re-armed after 4.
let autofillPk = null; // { ctrl, at }
function stopAutofillPasskey() { autofillPk?.ctrl.abort(); autofillPk = null; }
async function armAutofillPasskey() {
  if (user || acctMode !== "login" || !passkeySupported() || (autofillPk && Date.now() - autofillPk.at < 240000)) return;
  try { if (!(await PublicKeyCredential.isConditionalMediationAvailable?.())) return; } catch { return; }
  stopAutofillPasskey();
  const me = (autofillPk = { ctrl: new AbortController(), at: Date.now() });
  try {
    const o = await apiCall("POST", "/api/passkey/options", {});
    if (!o.ok || autofillPk !== me) return;
    const credential = await getPasskey(o.options, { signal: me.ctrl.signal, mediation: "conditional" });
    if (autofillPk === me) autofillPk = null;
    const r = await apiCall("POST", "/api/passkey/login", { id: o.id, credential });
    if (!r.ok) return acctMsg(r.error);
    await signedIn(r.user);
  } catch (e) {
    if (autofillPk === me) autofillPk = null;
    if (!cancelled(e) && e?.name !== "AbortError") console.warn("passkey autofill", e);
  }
}
$("#acctEmailInput").addEventListener("focus", armAutofillPasskey);

$("#acctForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const mode = acctMode;
  const email = $("#acctEmailInput").value.trim();
  const password = $("#acctPassword").value;
  acctMsg("");
  if (mode === "signup" && !$("#ageInput").checked) return acctMsg("Accounts are for people 13 and older. Tick the box to confirm your age.");
  busy(e.target, true);
  try {
    const r = await apiCall("POST", mode === "signup" ? "/api/signup" : "/api/login", mode === "signup" ? { email, password, age: true } : { email, password });
    if (!r.ok) return acctMsg(r.error);
    pendingPassword = password;
    if (r.needsCode) { showCodeStep(r.email, "verify"); return acctMsg("We emailed you a 6-digit code.", false); }
    if (r.mfa) { $("#acctPassword").value = ""; return showMfa(r.mfa, email); }
    $("#acctPassword").value = "";
    await signedIn(r.user);
  } catch { acctMsg("You're offline. Connect to sign in."); }
  finally { busy(e.target, false); }
});

$("#forgotBtn").addEventListener("click", async () => {
  const email = $("#acctEmailInput").value.trim();
  if (!email) return acctMsg("Enter your email first, then tap “Forgot password”.");
  try {
    const r = await apiCall("POST", "/api/forgot", { email });
    if (!r.ok) return acctMsg(r.error);
    showCodeStep(email, "reset");
    acctMsg("If there's an account for that email, we sent it a 6-digit code.", false);
  } catch { acctMsg("You're offline. Connect to reset your password."); }
});

$("#acctCode").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = $("#codeInput").value.trim();
  const newPassword = $("#newPw").value;
  busy(e.target, true);
  try {
    const r = codePurpose === "reset"
      ? await apiCall("POST", "/api/reset", { email: pendingEmail, code, password: newPassword })
      : await apiCall("POST", "/api/verify", { email: pendingEmail, code });
    if (!r.ok) return acctMsg(r.error);
    $("#acctPassword").value = ""; $("#newPw").value = "";
    if (r.signIn) {
      rememberPassword(pendingEmail, newPassword);
      hideCodeStep(); setAcctMode("login");
      $("#acctEmailInput").value = pendingEmail;
      return acctMsg("Password changed. Sign in with your new password.", false);
    }
    await signedIn(r.user);
  } catch { acctMsg("You're offline. Try again when connected."); }
  finally { busy(e.target, false); }
});

$("#resendBtn").addEventListener("click", async () => {
  try {
    const r = codePurpose === "reset"
      ? await apiCall("POST", "/api/forgot", { email: pendingEmail })
      : await apiCall("POST", "/api/resend", { email: pendingEmail });
    acctMsg(r.ok ? "Sent a new code." : r.error, !r.ok);
  } catch { acctMsg("You're offline."); }
});
$("#codeBack").addEventListener("click", () => { acctMsg(""); pendingPassword = ""; hideCodeStep(); });

$("#signOutBtn").addEventListener("click", async () => {
  try { await apiCall("POST", "/api/logout", {}); } catch {}
  user = null;
  myProfile = undefined;
  sec = null;
  chat = null; convo = null; $("#chatSheet").hidden = true; renderChat();
  renderBlocked([]);
  renderAccount();
  renderAll();
  showToast("Signed out. Your progress stays on this device.");
});

$("#deleteAcctBtn").addEventListener("click", async () => {
  const pw = prompt("This deletes your account and the progress saved in it (progress on this device stays). Enter your password to confirm:");
  if (!pw) return;
  const r = await apiCall("POST", "/api/delete-account", { password: pw }).catch(() => ({ ok: false, error: "You're offline." }));
  if (!r.ok) return showToast(r.error);
  user = null;
  renderAccount();
  showToast("Account deleted");
});

$("#accountBtn").addEventListener("click", () => {
  switchTab("more");
  $("#account").scrollIntoView({ behavior: "smooth", block: "start" });
  if (!user) setTimeout(() => $("#acctEmailInput").focus(), 300);
});

async function initAccount() {
  try {
    const r = await apiCall("GET", "/api/me");
    apiUp = r.status === 200 && r.ok;
    user = r.user || null;
  } catch {
    // Offline: assume the API exists on our own site; we'll check again when online.
    apiUp = location.hostname !== "localhost" && !location.hostname.endsWith("github.io");
  }
  renderAccount();
  if (user) { await loadProfile(); renderAll(); renderAccount(); syncNow(); loadSecurity({ nudge: true }); }
  await checkInvite();
}

// ?invite=<token>: pre-fill sign-up for the invited address (the role applies once it's confirmed).
async function checkInvite() {
  const token = new URLSearchParams(location.search).get("invite");
  if (!token || !apiUp) return;
  history.replaceState(null, "", location.pathname + location.hash);
  const note = $("#inviteNote");
  try {
    const r = await apiCall("GET", `/api/invite?token=${encodeURIComponent(token)}`);
    switchTab("more");
    note.hidden = false;
    if (!r.ok) { note.textContent = r.error; note.classList.add("bad"); return; }
    const as = r.role === "member" ? "" : ` as ${r.role_label}`;
    if (r.accepted) {
      note.textContent = `Invitation accepted. You're ${r.role_label}${r.role === "member" ? "" : ": open the admin console below"}.`;
      await loadProfile(); renderAccount();
      return;
    }
    if (user) { note.textContent = `This invitation${as} is for ${r.email}. Sign out, then sign in or create an account with that address.`; return; }
    note.textContent = r.has_account
      ? `You're invited${as}. Sign in with ${r.email} to accept.`
      : `You're invited${as}! Create your account with ${r.email}: pick a password, tap Create account, then enter the code we email you.`;
    setAcctMode(r.has_account ? "login" : "signup");
    $("#acctEmailInput").value = r.email;
    $("#acctPassword").focus();
  } catch { /* offline: ignore */ }
}
window.addEventListener("online", () => (user ? syncNow() : initAccount()));
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && user && Date.now() - lastSync > 60000) syncNow();
});

/* ---------- Streaks, tiers, badges, leaderboards ---------- */
const BADGE_BY = Object.fromEntries(BADGES.map((b) => [b.id, b]));
const TIER_BY = Object.fromEntries(TIERS.map((t) => [t.id, t]));
let board = "week";
let myProfile;            // undefined = not loaded, null = none yet
let myRole = null;

function renderStrip() {
  const s = statsNow();
  $("#ssStreak").textContent = s.streak;
  $("#ssFlame").className = "flame " + (s.doneToday ? "lit" : s.streak ? "" : "cold");
  $("#statusStrip").classList.toggle("needs-restore", !!s.restoreDays.length);
  $("#ssTierIcon").textContent = s.tier.icon;
  $("#ssTier").textContent = s.tier.name;
  $("#ssXp").textContent = s.xp.toLocaleString();
}
$("#statusStrip").addEventListener("click", () => switchTab("community"));

const DAYNAME = new Intl.DateTimeFormat(undefined, { weekday: "long" });
function streakNote(s) {
  if (!s.streak) return s.restoreDays.length ? "Streak broke. You can restore it." : "Spot a plate today to start a streak";
  const by = DAYNAME.format(s.streakUntil - 36e5); // the last day you can spot to keep it
  if (s.safeUntilMonday) return `day streak · weekend: safe until ${by} night`;
  if (s.doneToday) return `day streak · safe until ${by} night`;
  const hrs = Math.max(0, Math.round((s.streakUntil - Date.now()) / 36e5));
  return hrs <= 24 ? `day streak · spot one in ${hrs}h to keep it` : `day streak · spot one by ${by} night`;
}

$("#restoreBtn").addEventListener("click", () => {
  const s = statsNow();
  if (!s.restoreDays.length) return;
  const now = Date.now();
  data.restores ||= {};
  for (const d of s.restoreDays) data.restores[d] = now;
  save();
  renderAll();
  const after = statsNow();
  showToast(`🛟 Streak restored: ${after.streak} days · ${after.restoresLeft} restore${after.restoresLeft === 1 ? "" : "s"} left this month`);
});

function renderCommunity(fetchBoard) {
  const s = statsNow();
  const tierIdx = TIERS.indexOf(s.tier);
  $("#meEmblem").style.setProperty("--tc", s.tier.color);
  $("#meTierIcon").textContent = s.tier.icon;
  $("#meTier").textContent = s.tier.name;
  $("#meName").textContent = myProfile?.handle ? myProfile.handle + (STAFF_LABEL[myRole] ? ` · ${STAFF_LABEL[myRole]}` : "") : user ? "No road name yet" : "You (not signed in)";
  const pct = s.next ? ((s.sightings - s.tier.min) / (s.next.min - s.tier.min)) * 100 : 100;
  $("#meTierFill").style.width = pct + "%";
  $("#meNext").textContent = s.next ? `${s.toNext.toLocaleString()} more sightings to ${s.next.icon} ${s.next.name} · ${s.sightings.toLocaleString()} / 2,500` : "Top tier. You've seen it all.";
  $("#meStreak").textContent = s.streak;
  $("#meFlame").className = "flame " + (s.doneToday ? "lit" : s.streak ? "" : "cold");
  $("#meStreakNote").textContent = streakNote(s);
  $("#meRestores").textContent = s.restoresLeft;
  $("#restoreCard").hidden = !s.restoreDays.length;
  if (s.restoreDays.length) {
    const n = s.restoreDays.length;
    const names = s.restoreDays.map((d) => DAYNAME.format(d * 864e5 + 12 * 36e5)).join(" and ");
    $("#restoreText").textContent = `You missed ${names}. Use ${n} restore${n === 1 ? "" : "s"} (of ${s.restoresLeft} left this month) to bring back your ${s.restoreTo}-day streak.`;
  }
  $("#meWeekXp").textContent = s.weekXp.toLocaleString();

  $("#tierLadder").innerHTML = TIERS.map((t, i) => `
    <li class="${i < tierIdx ? "got" : ""} ${i === tierIdx ? "cur" : ""}">
      <span class="lic" style="background:${t.color}">${t.icon}</span>
      <span class="lnm">${t.name}</span><span class="lmin">${t.min.toLocaleString()}+</span>
    </li>`).join("");

  $("#badgeCount").textContent = `${s.badges.length}/${BADGES.length}`;
  $("#badges").innerHTML = BADGES.map((b) => {
    const got = s.badges.includes(b.id);
    return `<div class="badge ${got ? "got" : "locked"}" title="${b.desc}"><span class="bi">${b.icon}</span><b>${b.name}</b><small>${b.desc}</small></div>`;
  }).join("");

  renderJoin();
  if (fetchBoard) { loadBoard(); loadChat(); }
}

function renderJoin(editing = false) {
  const signedOut = !user;
  $("#joinSignedOut").hidden = !signedOut || !apiUp;
  const needsName = user && myProfile !== undefined && !myProfile?.handle;
  $("#joinForm").hidden = !(user && (needsName || editing));
  $("#joinTitle").textContent = editing ? "Edit your profile" : "Pick your road name";
  $("#joinCancel").hidden = !editing;
  $("#agreeRow").hidden = !!myProfile?.agreed;
  $("#editProfile").hidden = !(user && myProfile?.handle) || editing;
}

async function loadProfile() {
  if (!user) { myProfile = undefined; myRole = null; return; }
  try {
    const r = await apiCall("GET", "/api/profile");
    if (r.ok) { myProfile = r.profile; myRole = r.role; renderAccount(); renderJoin(!$("#joinCancel").hidden); maybeAskGuidelines(); loadBlocked(); loadChat(); }
  } catch {}
}

async function loadBoard() {
  if (!apiUp) { $("#board").innerHTML = `<li class="empty">Leaderboards need an internet connection.</li>`; return; }
  if (user && myProfile === undefined) { await loadProfile(); renderCommunity(false); }
  try {
    const r = await apiCall("GET", `/api/community?board=${board}`);
    if (!r.ok) throw 0;
    const unit = board === "streak" ? "days" : "XP";
    $("#boardNote").textContent = board === "week"
      ? `Resets in ${until(r.weekEnds)} · ${r.players} player${r.players === 1 ? "" : "s"}`
      : board === "streak" ? "Current streaks, longest first." : "Total XP, all time.";
    const localBlocked = new Set(blockedLocal().map((h) => h.toLowerCase()));
    r.top = r.top.filter((x) => x.me || !localBlocked.has(String(x.handle).toLowerCase()));
    $("#board").innerHTML = r.top.length ? r.top.map((x) => `
      <li class="${x.me ? "me" : ""}">
        <span class="rk">${x.rank}</span>
        <span class="ti" title="${TIER_BY[x.tier]?.name || ""}">${TIER_BY[x.tier]?.icon || ""}</span>
        <span class="nm">${esc(x.handle)}${x.role ? `<span class="tag ${x.role}">${STAFF_LABEL[x.role] || x.role}</span>` : ""}${x.home ? `<small>${x.home}</small>` : ""}</span>
        <span class="val">${board === "streak" ? "🔥" : ""}${x.value.toLocaleString()} <small>${unit}</small></span>
        <button class="row-more" type="button" data-player="${esc(x.handle)}" aria-label="Report or block ${esc(x.handle)}">⋯</button>
      </li>`).join("")
      : `<li class="empty">${board === "week" ? "No one's on the board this week yet. Spot a plate to take #1!" : "No one here yet."}</li>`;
    const me = r.me;
    $("#meRank").textContent = board === "week" && me?.rank ? `#${me.rank}` : board === "week" ? "–" : $("#meRank").textContent;
    $("#boardMe").textContent = !user ? "" : !me?.handle ? "Pick a road name to appear here."
      : me.hidden ? "Your profile is hidden from leaderboards by the site's staff."
      : me.held ? "Several players reported your road name, so you're off the leaderboards until staff review it. You can change your name with Edit profile."
      : myProfile && !myProfile.agreed ? "Agree to the Community Guidelines (Edit profile) to appear on leaderboards."
      : !me.public ? "You've chosen not to appear on leaderboards."
      : me.rank ? `You're #${me.rank} with ${me.value.toLocaleString()} ${unit}.` : "Spot a plate to get on this board.";
  } catch {
    $("#board").innerHTML = `<li class="empty">Couldn't load the leaderboard. Check your connection.</li>`;
  }
}

function until(t) {
  const ms = Math.max(0, t - Date.now()), d = Math.floor(ms / 864e5), h = Math.floor((ms % 864e5) / 36e5);
  return d ? `${d}d ${h}h` : `${h}h ${Math.floor((ms % 36e5) / 6e4)}m`;
}
const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

$$("[data-board]").forEach((b) => b.addEventListener("click", () => {
  board = b.dataset.board;
  $$("[data-board]").forEach((x) => x.classList.toggle("on", x === b));
  loadBoard();
}));

$("#homeInput").innerHTML += STATES.map((s) => `<option value="${s.a}">${s.n}</option>`).join("");
$("#joinSignIn").addEventListener("click", () => $("#accountBtn").click());
$("#editProfile").addEventListener("click", () => {
  $("#handleInput").value = myProfile?.handle || "";
  $("#homeInput").value = myProfile?.home || "";
  $("#publicInput").checked = myProfile?.public !== false;
  renderJoin(true);
  $("#joinForm").scrollIntoView({ behavior: "smooth", block: "center" });
});
$("#joinCancel").addEventListener("click", () => renderJoin(false));
$("#joinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = $("#joinMsg");
  msg.hidden = true;
  const payload = { home: $("#homeInput").value, public: $("#publicInput").checked, tz: TZ };
  if (!myProfile?.agreed) {
    if (!$("#agreeInput").checked) { msg.textContent = "Tick the box to agree to the Community Guidelines."; msg.hidden = false; return; }
    payload.agree = true;
  }
  const h = $("#handleInput").value.trim();
  if (h !== (myProfile?.handle || "")) payload.handle = h;
  try {
    const r = await apiCall("PUT", "/api/profile", payload);
    if (!r.ok) { msg.textContent = r.error; msg.hidden = false; return; }
    myProfile = r.profile; myRole = r.role;
    await syncNow();
    renderCommunity(true);
    renderJoin(false);
    showToast(`You're on the board as ${myProfile.handle}`);
  } catch { msg.textContent = "You're offline."; msg.hidden = false; }
});

function celebrateTier(t) {
  $("#celebratePlate").textContent = t.icon;
  $("#celebrateTitle").textContent = `New tier: ${t.name}!`;
  $("#celebrateText").textContent = `You've reached ${t.min.toLocaleString()} sightings. Keep spotting to climb higher.`;
  $("#celebrate").hidden = false;
}

/* ---------- Sign-in second step, passkeys, authenticator app ---------- */
let mfa = null; // { ticket, methods, i, email } while the second step is open
let pkPrompt = null; // AbortController for an open passkey prompt
const stopPkPrompt = () => { if (pkPrompt) { pkPrompt.abort(); pkPrompt = null; } };

function showMfa(m, email) {
  const methods = m.methods.filter((k) => k !== "passkey" || passkeySupported());
  mfa = { ticket: m.ticket, methods, i: 0, email };
  $("#acctForm").hidden = true;
  $("#acctMfa").hidden = false;
  $("#mfaEmail").textContent = email;
  showMfaMethod();
}
function hideMfa() { stopPkPrompt(); mfa = null; $("#acctMfa").hidden = true; renderAccount(); }
async function showMfaMethod() {
  stopPkPrompt();
  const kind = mfa.methods[mfa.i];
  $("#mfaPasskey").hidden = kind !== "passkey";
  $("#mfaTotp").hidden = kind !== "totp";
  $("#mfaEmailForm").hidden = kind !== "email";
  const next = mfa.methods[(mfa.i + 1) % mfa.methods.length];
  $("#mfaOther").hidden = mfa.methods.length < 2;
  $("#mfaOther").textContent = { passkey: "Use my passkey instead", totp: "Use my authenticator app instead", email: "Email me a code instead" }[next];
  acctMsg("");
  if (kind === "totp") { $("#mfaTotpCode").value = ""; $("#mfaTotpCode").focus(); }
  if (kind === "email") {
    $("#mfaEmailCode").value = "";
    try {
      const r = await apiCall("POST", "/api/mfa/email/send", { ticket: mfa.ticket });
      if (!r.ok) return mfaFail(r);
      acctMsg(`We emailed a 6-digit code to ${r.email}.`, false);
      $("#mfaEmailCode").focus();
    } catch { acctMsg("You're offline. Connect to sign in."); }
  }
  if (kind === "passkey") mfaPasskey();
}
async function mfaPasskey() {
  try {
    const o = await apiCall("POST", "/api/mfa/passkey/options", { ticket: mfa.ticket });
    if (!o.ok) return mfaFail(o);
    pkPrompt = new AbortController();
    const credential = await getPasskey(o.options, { signal: pkPrompt.signal });
    const r = await apiCall("POST", "/api/mfa/passkey", { ticket: mfa.ticket, credential });
    if (!r.ok) return mfaFail(r);
    await mfaDone(r);
  } catch (e) {
    if (!cancelled(e)) acctMsg("That passkey didn't work. Try again, or use another way.");
  }
}
function mfaFail(r) { acctMsg(r.error); if (r.code === "expired") hideMfa(); }
async function mfaDone(r) { hideMfa(); await signedIn(r.user); }
async function mfaCode(path, input, form) {
  busy(form, true);
  try {
    const r = await apiCall("POST", path, { ticket: mfa.ticket, code: input.value.replace(/\s/g, "") });
    if (!r.ok) { input.select(); return mfaFail(r); }
    await mfaDone(r);
  } catch { acctMsg("You're offline. Connect to sign in."); }
  finally { busy(form, false); }
}
$("#mfaPasskeyBtn").addEventListener("click", mfaPasskey);
$("#mfaTotp").addEventListener("submit", (e) => { e.preventDefault(); mfaCode("/api/mfa/totp", $("#mfaTotpCode"), e.target); });
$("#mfaEmailForm").addEventListener("submit", (e) => { e.preventDefault(); mfaCode("/api/mfa/email", $("#mfaEmailCode"), e.target); });
$("#mfaOther").addEventListener("click", () => { if (!mfa) return; mfa.i = (mfa.i + 1) % mfa.methods.length; showMfaMethod(); });
$("#mfaCancel").addEventListener("click", () => { hideMfa(); acctMsg(""); pendingPassword = ""; });

// Passkey on its own: no email or password.
$("#passkeySignIn").addEventListener("click", async () => {
  acctMsg("");
  stopAutofillPasskey(); // only one passkey prompt at a time
  try {
    const o = await apiCall("POST", "/api/passkey/options", {});
    if (!o.ok) return acctMsg(o.error);
    const credential = await getPasskey(o.options);
    const r = await apiCall("POST", "/api/passkey/login", { id: o.id, credential });
    if (!r.ok) return acctMsg(r.error);
    await signedIn(r.user);
  } catch (e) {
    if (!cancelled(e)) acctMsg("Couldn't use a passkey here. Sign in with your email and password.");
  }
});

/* Security settings */
let sec = null;
const secDate = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" });
function secMsg(t, bad = false) { const el = $("#secMsg"); el.textContent = t || ""; el.classList.toggle("bad", bad); el.hidden = !t; }

async function loadSecurity({ nudge = false } = {}) {
  if (!user) return;
  try {
    const r = await apiCall("GET", "/api/security");
    if (!r.ok) return;
    sec = r;
    renderSecurity();
    if (nudge && r.nudge) showNudge();
  } catch {}
}
function renderSecurity() {
  if (!sec) return;
  const n = sec.passkeys.length;
  $("#pkAdd").hidden = !passkeySupported();
  $("#pkAdd").textContent = n ? "Add another" : "Add a passkey";
  $("#pkState").textContent = n
    ? `${n} passkey${n === 1 ? "" : "s"}. Sign in with one, no password needed.`
    : passkeySupported() ? "Face ID, fingerprint or screen lock. Also signs you in without a password." : "This browser can't make passkeys. Try the authenticator app.";
  $("#pkList").innerHTML = sec.passkeys.map((k) => `<li><span><b>${esc(k.label || "Passkey")}</b><small>${k.provider && k.provider !== k.label ? `${esc(k.provider)} · ` : ""}Added ${secDate.format(k.created_at)}${k.last_used_at ? ` · last used ${secDate.format(k.last_used_at)}` : ""}</small></span><span class="pk-acts"><button class="linkbtn" type="button" data-pk-rename="${esc(k.id)}" data-label="${esc(k.label || "")}">Rename</button><button class="linkbtn danger-link" type="button" data-pk="${esc(k.id)}">Remove</button></span></li>`).join("");
  $("#totpStart").textContent = sec.totp ? "Replace" : "Set up";
  $("#totpRemove").hidden = !sec.totp;
  $("#totpState").textContent = sec.totp ? `On since ${secDate.format(sec.totp_created_at)}. Signing in asks for a code from your app.` : "6-digit codes from an app such as Google Authenticator, 1Password or Authy.";
  $("#secIntro").textContent = n || sec.totp
    ? "Your account is protected. Signing in with your password also asks for a passkey or a code. If you ever lose them, we can email you a code instead."
    : "Add a passkey or an authenticator app. Signing in with your password will then ask for it too, so no one else can get in with just your password.";
}

async function addPasskey() {
  secMsg("");
  try {
    const o = await apiCall("POST", "/api/security/passkey/options", {});
    if (!o.ok) return secMsg(o.error, true);
    const credential = await createPasskey(o.options);
    const r = await apiCall("POST", "/api/security/passkey", { id: o.id, credential });
    if (!r.ok) return secMsg(r.error, true);
    secMsg(`Passkey added (${r.label}). Next time, tap “Sign in with a passkey”.`);
    await loadSecurity();
  } catch (e) {
    if (cancelled(e)) return;
    secMsg(e.name === "InvalidStateError" ? "This device already has a passkey for your account." : "This device couldn't make a passkey. Try the authenticator app instead.", true);
  }
}
$("#pkAdd").addEventListener("click", addPasskey);
$("#pkList").addEventListener("click", async (e) => {
  const rn = e.target.closest("[data-pk-rename]");
  if (rn) {
    // An inline field, not prompt(): some browsers and in-app browsers block or silence pop-ups.
    const li = rn.closest("li");
    li.innerHTML = `<form class="pk-rename">
      <input aria-label="Passkey name" maxlength="60" autocomplete="off" placeholder="For example “1Password” or “Work laptop”" value="${esc(rn.dataset.label)}" />
      <button class="btn" type="submit">Save</button><button class="linkbtn" type="button" data-pk-cancel>Cancel</button></form>`;
    const input = li.querySelector("input");
    input.focus(); input.select();
    li.querySelector("[data-pk-cancel]").addEventListener("click", () => renderSecurity());
    li.querySelector("form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const label = input.value.trim();
      if (!label) { secMsg("Give it a name (up to 60 characters).", true); input.focus(); return; }
      const r = await apiCall("POST", "/api/security/passkey/rename", { id: rn.dataset.pkRename, label });
      secMsg(r.ok ? `Renamed to “${r.label}”.` : r.error, !r.ok);
      if (r.ok) loadSecurity();
    });
    return;
  }
  const b = e.target.closest("[data-pk]");
  if (!b) return;
  const password = prompt("Enter your password to remove this passkey:");
  if (!password) return;
  const r = await apiCall("POST", "/api/security/passkey/remove", { id: b.dataset.pk, password });
  secMsg(r.ok ? "Passkey removed." : r.error, !r.ok);
  if (r.ok) loadSecurity();
});

async function startTotp() {
  secMsg("");
  const r = await apiCall("POST", "/api/security/totp/start", {});
  if (!r.ok) return secMsg(r.error, true);
  // The SVG comes from our own server and is only geometry (src/vendor/qr.js).
  const svg = new DOMParser().parseFromString(r.qr_svg, "image/svg+xml").documentElement;
  $("#totpQr").replaceChildren(document.importNode(svg, true));
  $("#totpSecret").textContent = r.secret.replace(/(.{4})/g, "$1 ").trim();
  $("#totpLink").href = r.uri;
  $("#totpCode").value = "";
  $("#totpSetup").hidden = false;
  $("#totpSetup").scrollIntoView({ block: "center", behavior: "smooth" });
}
$("#totpStart").addEventListener("click", startTotp);
$("#totpCancel").addEventListener("click", () => { $("#totpSetup").hidden = true; secMsg(""); });
$("#totpSetup").addEventListener("submit", async (e) => {
  e.preventDefault();
  busy(e.target, true);
  try {
    const r = await apiCall("POST", "/api/security/totp/confirm", { code: $("#totpCode").value.replace(/\s/g, "") });
    if (!r.ok) return secMsg(r.error, true);
    $("#totpSetup").hidden = true;
    secMsg("Authenticator app is on. Signing in will ask for its code.");
    await loadSecurity();
  } finally { busy(e.target, false); }
});
$("#totpRemove").addEventListener("click", async () => {
  const password = prompt("Enter your password to turn off the authenticator app:");
  if (!password) return;
  const r = await apiCall("POST", "/api/security/totp/remove", { password });
  secMsg(r.ok ? "Authenticator app turned off." : r.error, !r.ok);
  if (r.ok) loadSecurity();
});

// The prompt to set one up: after signing in, until they do (or snooze it for 14 days).
function showNudge() {
  $("#nudgePasskey").hidden = !passkeySupported();
  $("#nudgeTotp").classList.toggle("ghost", passkeySupported());
  $("#secNudge").hidden = false;
}
const closeNudge = () => ($("#secNudge").hidden = true);
$("#nudgePasskey").addEventListener("click", () => { closeNudge(); switchTab("more"); $("#security").scrollIntoView({ block: "start" }); addPasskey(); });
$("#nudgeTotp").addEventListener("click", () => { closeNudge(); switchTab("more"); startTotp(); });
$("#nudgeLater").addEventListener("click", async () => {
  closeNudge();
  try { await apiCall("POST", "/api/security/snooze", {}); } catch {}
  showToast("OK. You can add one any time in More → Security.");
});

/* ---------- Community Guidelines: report and block players ---------- */
// Signed out, blocks are kept on this device; signed in, they're saved to the account.
const blockedLocal = () => { try { return JSON.parse(localStorage.getItem("allplates.blocked") || "[]"); } catch { return []; } };
const setBlockedLocal = (list) => localStorage.setItem("allplates.blocked", JSON.stringify([...new Set(list)].slice(-200)));
let playerHandle = null;
let playerMsgId = null; // set when the sheet is about one chat message

const PLAYER_REASONS = { offensive_name: "Offensive or inappropriate road name", harassment: "Harassment or hate", impersonation: "Pretending to be staff or someone else", cheating: "Cheating (impossible scores)", sexual: "Nudity or sexual content", other: "Something else" };
const MESSAGE_REASONS = { sexual: "Nudity or sexual content", harassment: "Harassment or hate", child_safety: "A child may be at risk", personal_info: "Sharing or asking for personal information", spam: "Spam or scams", other: "Something else" };

function playerMsg(t, bad = false) { const el = $("#playerMsg"); el.textContent = t || ""; el.hidden = !t; el.style.color = bad ? "#ffb4ae" : ""; }
function openPlayer(handle, msg = null) {
  playerHandle = handle;
  playerMsgId = msg?.id ?? null;
  const mine = !!msg?.me;
  $("#playerTitle").textContent = msg ? `Message from ${handle}` : handle;
  $("#reportOpen").textContent = msg ? "Report this message" : "Report this player";
  $("#reportOpen").hidden = mine;
  $("#blockBtn").hidden = mine;
  $("#dmAskBtn").hidden = mine || !user || !chat?.can || myProfile?.handle?.toLowerCase() === handle.toLowerCase()
    || (chat.dms || []).some((d) => d.handle.toLowerCase() === handle.toLowerCase());
  $("#msgDelete").hidden = !msg || !(mine || chat?.staff);
  $("#msgDelete").textContent = mine ? "Delete my message" : "Remove message (staff)";
  const reasons = msg ? MESSAGE_REASONS : PLAYER_REASONS;
  $("#reportReasons").innerHTML = Object.entries(reasons).map(([k, v]) => `<label><input type="radio" name="reason" value="${k}" /> ${v}</label>`).join("");
  $("#reportForm").querySelector("p").textContent = msg
    ? "What's wrong with this message? Messages reported for nudity, sexual content or a child at risk are taken down right away."
    : "Why are you reporting them? Staff review every report.";
  $("#playerMenu").hidden = false; $("#reportForm").hidden = true; playerMsg("");
  $("#reportForm").reset();
  $("#playerSheet").hidden = false;
}
const closeSheets = () => { $("#playerSheet").hidden = true; $("#guideSheet").hidden = true; $("#tempSheet").hidden = true; };
$$("[data-close]").forEach((b) => b.addEventListener("click", closeSheets));
$("#board").addEventListener("click", (e) => { const b = e.target.closest("[data-player]"); if (b) openPlayer(b.dataset.player); });
$("#reportOpen").addEventListener("click", () => { $("#playerMenu").hidden = true; $("#reportForm").hidden = false; playerMsg(""); });

async function blockPlayer(handle) {
  if (user) {
    const r = await apiCall("POST", "/api/block", { handle });
    if (!r.ok) throw new Error(r.error);
    renderBlocked(r.blocked);
  } else setBlockedLocal([...blockedLocal(), handle]);
}
$("#blockBtn").addEventListener("click", async () => {
  try {
    await blockPlayer(playerHandle);
    closeSheets(); showToast(`Blocked ${playerHandle}. You won't see them on leaderboards or in chat.`); loadBoard();
    if (convo?.dm && convo.handle.toLowerCase() === playerHandle.toLowerCase()) closeConvo();
    loadChat(); if (convo) loadMsgs();
  } catch (err) { playerMsg(err.message || "Couldn't block. Check your connection.", true); }
});
$("#reportForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const reason = $("#reportForm").querySelector("input[name=reason]:checked")?.value;
  if (!reason) return playerMsg("Choose a reason.", true);
  busy(e.target, true);
  try {
    const r = await apiCall("POST", "/api/report", playerMsgId
      ? { messageId: playerMsgId, reason, details: $("#reportDetails").value.trim() }
      : { handle: playerHandle, reason, details: $("#reportDetails").value.trim() });
    if (!r.ok) return playerMsg(r.error, true);
    const blocked = $("#reportBlock").checked;
    if (blocked) await blockPlayer(playerHandle).catch(() => {});
    closeSheets();
    showToast(r.hidden ? "Thanks. The message was taken down until staff review it." : "Thanks. Staff review every report, usually within 24 hours.");
    loadBoard();
    if (blocked && convo?.dm && convo.handle.toLowerCase() === playerHandle.toLowerCase()) closeConvo();
    if (convo) loadMsgs();
    loadChat();
  } catch { playerMsg("You're offline. Try again when you're connected.", true); }
  finally { busy(e.target, false); }
});

function renderBlocked(list) {
  $("#blockedBox").hidden = !list?.length;
  $("#blockedList").innerHTML = (list || []).map((b) => `<li><span><b>${esc(b.handle || "A player with no road name")}</b></span><button class="linkbtn" type="button" data-unblock="${b.id}">Unblock</button></li>`).join("");
}
async function loadBlocked() {
  if (!user) return renderBlocked([]);
  try {
    // Blocks made while signed out move to the account.
    const local = blockedLocal();
    for (const handle of local) await apiCall("POST", "/api/block", { handle }).catch(() => {});
    if (local.length) setBlockedLocal([]);
    const r = await apiCall("GET", "/api/blocks");
    if (r.ok) renderBlocked(r.blocked);
  } catch {}
}
$("#blockedList").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-unblock]");
  if (!b) return;
  const r = await apiCall("POST", "/api/block", { unblock: Number(b.dataset.unblock) });
  if (r.ok) { renderBlocked(r.blocked); showToast("Unblocked."); }
});

$("#dmAskBtn").addEventListener("click", async () => {
  const r = await askDm(playerHandle);
  if (r.ok) { closeSheets(); showToast(`Asked ${playerHandle} to chat. Nothing can be sent until they accept.`); }
  else playerMsg(r.error, true);
});
$("#msgDelete").addEventListener("click", async () => {
  const r = await apiCall("POST", "/api/chat/delete", { id: playerMsgId });
  if (r.ok) { closeSheets(); showToast("Message removed."); loadMsgs(); } else playerMsg(r.error, true);
});

/* ---------- Chat: forums you join yourself, private chats both players accept ---------- */
let chat = null;   // GET /api/chat: { can, why, staff, dmOpen, rooms, dms }
let convo = null;  // the open conversation: { room, name, about } or { dm, handle, status }
let convoSig = "";

const CHAT_GATE = {
  signedOut: "Sign in to chat. Chat is for players 13 and older.",
  name: "Pick a road name above to use chat.",
  held: "Chat is paused while staff review reports about your account.",
  muted: "Staff have turned off chat for your account. You can still read forums you joined. Think it's a mistake? Use the contact form.",
  suspended: "This account is suspended.",
};
function chatHomeMsg(t, good = false) { const el = $("#chatHomeMsg"); el.textContent = t || ""; el.hidden = !t; el.className = `acct-msg ${good ? "good" : "bad"}`; }

async function loadChat() {
  if (!user || !apiUp) { chat = null; return renderChat(); }
  try {
    const r = await apiCall("GET", "/api/chat");
    if (r.ok) { chat = r; renderChat(); }
  } catch {}
}
function renderChat() {
  const why = !user ? "signedOut" : chat?.why;
  $("#chatGate").hidden = !why || why === "agree";
  $("#chatGate").textContent = CHAT_GATE[why] || "";
  $("#chatAgree").hidden = why !== "agree";
  const home = !!chat && (!why || why === "muted" || why === "held");
  $("#chatHome").hidden = !home;
  if (!home) return;
  $("#roomList").innerHTML = chat.rooms.map((r) => `
    <li><span class="ci"><b>${esc(r.name)}</b><small>${esc(r.about)}</small></span>
      <span class="acts">${r.joined
        ? `<button class="btn" type="button" data-room-open="${r.key}">Open</button><button class="linkbtn" type="button" data-room-leave="${r.key}">Leave</button>`
        : `<button class="btn ghost" type="button" data-room-join="${r.key}" ${chat.can ? "" : "disabled"}>Join</button>`}</span></li>`).join("");
  $("#dmList").innerHTML = chat.dms.length ? chat.dms.map((d) => d.status === "request"
    ? `<li><span class="ci"><b>${esc(d.handle)}</b><small>wants to chat privately. No message is sent until you accept.</small></span>
        <span class="acts"><button class="btn" type="button" data-dm-accept="${d.id}">Accept</button><button class="btn ghost" type="button" data-dm-decline="${d.id}">Decline</button><button class="linkbtn" type="button" data-dm-player="${esc(d.handle)}">⋯</button></span></li>`
    : d.status === "waiting"
    ? `<li><span class="ci"><b>${esc(d.handle)}</b><small>Request sent. Waiting for them to accept.</small></span>
        <span class="acts"><button class="linkbtn" type="button" data-dm-close="${d.id}">Cancel</button></span></li>`
    : `<li><span class="ci"><b>${esc(d.handle)}</b><small>Private chat</small></span>
        <span class="acts"><button class="btn" type="button" data-dm-open="${d.id}">Open</button></span></li>`).join("")
    : `<li class="empty">No private chats.</li>`;
  $("#dmOpen").checked = chat.dmOpen;
  $("#dmAskForm").hidden = !chat.can;
}

async function chatPost(path, payload) {
  try {
    const r = await apiCall("POST", path, payload);
    if (r.ok && r.rooms) { chat = r; renderChat(); }
    return r;
  } catch { return { ok: false, error: "You're offline." }; }
}
async function askDm(handle) {
  const r = await chatPost("/api/chat/dm/request", { handle });
  return r;
}

$("#chatAgree").addEventListener("submit", async (e) => {
  e.preventDefault();
  const m = $("#chatAgreeMsg");
  if (!$("#chatAge").checked || !$("#chatRules").checked) { m.textContent = "Tick both boxes to use chat."; m.hidden = false; return; }
  m.hidden = true;
  const r = await chatPost("/api/chat/agree", { age: true, agree: true });
  if (!r.ok) { m.textContent = r.error; m.hidden = false; return; }
  if (myProfile) myProfile.agreed = true;
  renderJoin(false);
});
$("#roomList").addEventListener("click", async (e) => {
  const join = e.target.closest("[data-room-join]")?.dataset.roomJoin;
  const leave = e.target.closest("[data-room-leave]")?.dataset.roomLeave;
  const open = e.target.closest("[data-room-open]")?.dataset.roomOpen;
  chatHomeMsg("");
  if (join) { const r = await chatPost("/api/chat/room", { room: join, join: true }); if (!r.ok) return chatHomeMsg(r.error); openRoom(join); }
  if (leave) { const r = await chatPost("/api/chat/room", { room: leave, join: false }); if (r.ok) showToast("You left the forum."); }
  if (open) openRoom(open);
});
$("#dmList").addEventListener("click", async (e) => {
  const d = e.target.closest("button")?.dataset || {};
  chatHomeMsg("");
  if (d.dmAccept) { const r = await chatPost("/api/chat/dm/respond", { id: Number(d.dmAccept), accept: true }); if (!r.ok) return chatHomeMsg(r.error); openDm(Number(d.dmAccept)); }
  if (d.dmDecline) { const r = await chatPost("/api/chat/dm/respond", { id: Number(d.dmDecline), accept: false }); if (r.ok) showToast("Request declined. They aren't told why."); }
  if (d.dmClose) await chatPost("/api/chat/dm/close", { id: Number(d.dmClose) });
  if (d.dmOpen) openDm(Number(d.dmOpen));
  if (d.dmPlayer) openPlayer(d.dmPlayer);
});
$("#dmAskForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const h = $("#dmAskHandle").value.trim();
  if (!h) return chatHomeMsg("Enter their road name.");
  const r = await askDm(h);
  if (!r.ok) return chatHomeMsg(r.error);
  $("#dmAskHandle").value = "";
  chatHomeMsg(`Asked ${h}. You can send messages once they accept.`, true);
});
$("#dmOpen").addEventListener("change", async (e) => {
  const r = await chatPost("/api/chat/settings", { dmOpen: e.target.checked });
  if (r.ok) showToast(e.target.checked ? "Players can ask you for a private chat." : "Nobody can ask you for a private chat now.");
});

function openRoom(key) {
  const r = chat?.rooms.find((x) => x.key === key);
  if (!r) return;
  showConvo({ room: key, title: r.name, about: r.about });
}
function openDm(id) {
  const d = chat?.dms.find((x) => x.id === id);
  if (!d) return;
  showConvo({ dm: id, handle: d.handle, title: d.handle, about: "Private chat. Only the two of you can read it, unless one of you reports a message." });
}
function showConvo(c) {
  convo = c; convoSig = "";
  $("#chatTitle").textContent = c.title;
  $("#chatAbout").textContent = c.about;
  $("#chatEnd").hidden = !c.dm;
  $("#chatMsgs").innerHTML = "";
  $("#chatErr").hidden = true;
  $("#chatForm").hidden = !chat?.can;
  $("#chatSheet").hidden = false;
  loadMsgs();
  if (chat?.can && matchMedia("(pointer: fine)").matches) $("#chatInput").focus();
}
function closeConvo() { convo = null; $("#chatSheet").hidden = true; loadChat(); }
$("#chatBack").addEventListener("click", closeConvo);
$("#chatEnd").addEventListener("click", async () => {
  if (!convo?.dm || !confirm(`End your private chat with ${convo.handle}? Its messages are deleted for both of you.`)) return;
  await chatPost("/api/chat/dm/close", { id: convo.dm });
  closeConvo();
  showToast("Chat ended.");
});

const TIME = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const DAY_TIME = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
async function loadMsgs() {
  if (!convo) return;
  const c = convo;
  let r;
  try { r = await apiCall("GET", `/api/chat/messages?${c.room ? `room=${c.room}` : `dm=${c.dm}`}`); } catch { return; }
  if (c !== convo) return;
  if (!r.ok) { $("#chatErr").textContent = r.error; $("#chatErr").hidden = false; $("#chatForm").hidden = true; return; }
  const sig = JSON.stringify(r.messages.map((m) => [m.id, m.hidden]));
  if (sig === convoSig) return;
  convoSig = sig;
  const list = $("#chatMsgs");
  const atEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  const today = new Date().toDateString();
  list.innerHTML = r.messages.length ? r.messages.map((m) => `
    <li class="${m.me ? "mine" : ""} ${m.hidden ? "taken" : ""}">
      <div class="who">${m.me ? "You" : esc(m.handle)}${m.role ? `<span class="tag ${m.role}">${STAFF_LABEL[m.role] || m.role}</span>` : ""}
        <time>${(new Date(m.at).toDateString() === today ? TIME : DAY_TIME).format(m.at)}</time>
        <button class="msg-more" type="button" data-msg="${m.id}" aria-label="Report, block or delete">⋯</button></div>
      <div class="body">${m.hidden ? "Taken down until staff review it." : esc(m.body)}</div>
    </li>`).join("")
    : `<li class="empty">${c.room ? "No messages yet. Say hi!" : "You're connected. Say hi!"}</li>`;
  list._msgs = new Map(r.messages.map((m) => [m.id, m]));
  if (atEnd || !list.dataset.seen) list.scrollTop = list.scrollHeight;
  list.dataset.seen = "1";
}
$("#chatMsgs").addEventListener("click", (e) => {
  const b = e.target.closest("[data-msg]");
  if (!b) return;
  const m = $("#chatMsgs")._msgs?.get(Number(b.dataset.msg));
  if (m) openPlayer(m.handle, m);
});
$("#chatForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("#chatInput").value.trim();
  if (!text || !convo) return;
  const err = $("#chatErr");
  err.hidden = true;
  const r = await chatPost("/api/chat/send", convo.room ? { room: convo.room, body: text } : { dm: convo.dm, body: text });
  if (!r.ok) {
    err.textContent = r.error; err.hidden = false;
    if (r.why === "muted") { loadChat(); $("#chatForm").hidden = true; }
    return;
  }
  $("#chatInput").value = "";
  convoSig = "";
  await loadMsgs();
  $("#chatMsgs").scrollTop = $("#chatMsgs").scrollHeight;
});
// New messages and requests: checked every few seconds while chat is on screen.
setInterval(() => {
  if (document.visibilityState !== "visible" || !user || !apiUp) return;
  if (convo) loadMsgs();
  else if (!$("#view-community").hidden) loadChat();
}, 6000);

// Players who chose a road name before the guidelines existed are asked to agree.
function maybeAskGuidelines() {
  if (user && myProfile?.handle && !myProfile.agreed && !sessionStorage.getItem("allplates.guideAsked")) {
    sessionStorage.setItem("allplates.guideAsked", "1");
    $("#guideSheet").hidden = false;
  }
}
$("#guideAgree").addEventListener("click", async () => {
  const r = await apiCall("PUT", "/api/profile", { agree: true });
  if (r.ok) { myProfile = r.profile; closeSheets(); showToast("Thanks! You're back on the leaderboards."); renderJoin(false); loadBoard(); }
});

// The Android app download appears once a release carries the APK.
$("#apkBox").hidden = !ANDROID_APK;
$("#chromeInstall").innerHTML = ANDROID_APK
  ? "Or open this page in <strong>Chrome</strong> and tap <strong>Install app</strong> at the top (⋮ menu → <strong>Install app</strong>)."
  : "Open this page in <strong>Chrome</strong> and tap <strong>Install app</strong> at the top (⋮ menu → <strong>Install app</strong>).";

/* ---------- Location: follow the state you're in ---------- */
const PREFS_KEY = "allplates.prefs";
const prefs = (() => { try { return { speak: true, ...JSON.parse(localStorage.getItem(PREFS_KEY)) }; } catch { return { speak: true }; } })();
const savePrefs = () => localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
let geoWatch = null, geoState = "off", lastDetected = null; // off | wait | on | outside | denied | error

function setGeoUI() {
  const btn = $("#locAuto"), txt = $("#locAutoText");
  btn.hidden = !("geolocation" in navigator);
  btn.setAttribute("aria-pressed", String(geoState === "on" || geoState === "wait" || geoState === "outside"));
  btn.classList.toggle("busy", geoState === "wait");
  btn.classList.toggle("warn", geoState === "denied" || geoState === "error" || geoState === "outside");
  txt.textContent = {
    off: "Use my location", wait: "Finding you…", on: "Following your location",
    outside: "Outside the 50 states", denied: "Location blocked", error: "Location unavailable",
  }[geoState];
  $("#prefGeo").checked = !prefs.geoOff;
}

async function startGeo({ fromUser = false } = {}) {
  if (!("geolocation" in navigator)) return;
  if (prefs.geoOff) { delete prefs.geoOff; savePrefs(); }
  if (geoWatch != null) { setGeoUI(); return; }
  geoState = "wait"; setGeoUI();
  try { await loadGeo(); } catch { geoState = "error"; setGeoUI(); return; }
  watchGeo(false, fromUser);
}

// Coarse (network) location first: it's quick and easy on the battery. Phones without network
// location (no Google location services, or offline) never answer it, so fall back to GPS once.
function watchGeo(precise, fromUser) {
  geoWatch = navigator.geolocation.watchPosition(onPosition, (err) => {
    if (err.code === err.PERMISSION_DENIED) {
      stopGeo({ remember: false }); geoState = "denied"; setGeoUI();
      if (fromUser) showToast("Location is blocked. Allow it for this site in your browser settings.");
    } else if (geoState === "wait" && !precise) {
      navigator.geolocation.clearWatch(geoWatch);
      watchGeo(true, fromUser);
    } else if (geoState === "wait") { geoState = "error"; setGeoUI(); }
  }, { enableHighAccuracy: precise, maximumAge: 60000, timeout: precise ? 60000 : 20000 });
}

// remember: true only when switched off in More → Location & voice; other pauses last until the next visit.
function stopGeo({ remember = false } = {}) {
  if (geoWatch != null) navigator.geolocation.clearWatch(geoWatch);
  geoWatch = null; geoState = "off"; lastDetected = null;
  if (remember) { prefs.geoOff = true; savePrefs(); }
  setGeoUI();
}

function onPosition(pos) {
  const ab = stateAt(pos.coords.latitude, pos.coords.longitude);
  if (!ab) { geoState = "outside"; setGeoUI(); return; }
  geoState = "on"; setGeoUI();
  const first = lastDetected === null;
  lastDetected = ab;
  if (ab === data.current) return;
  data.current = ab;
  data.currentAt = Date.now();
  save();
  renderSpot();
  showToast(first ? `📍 You're in ${BY_ABBR[ab].n}` : `📍 Welcome to ${BY_ABBR[ab].n}!`);
  if (listening && prefs.speak) speak(`Now in ${BY_ABBR[ab].n}`);
}

$("#locAuto").addEventListener("click", () => (geoWatch != null ? stopGeo() : startGeo({ fromUser: true })));
$("#prefGeo").addEventListener("change", (e) => (e.target.checked ? startGeo({ fromUser: true }) : stopGeo({ remember: true })));

async function initGeo() {
  if (!("geolocation" in navigator)) { setGeoUI(); $("#prefGeo").disabled = true; $("#prefGeoNote").textContent = "This browser can't share your location."; return; }
  let perm = "prompt";
  try { perm = (await navigator.permissions.query({ name: "geolocation" })).state; } catch {}
  delete prefs.geo; // replaced by geoOff in 0.0.4 (location is on by default)
  if (perm === "denied") geoState = "denied";
  // Only follow location automatically once the player has allowed it. A first visit asks only
  // when they tap "Use my location" (as the Privacy Policy and Google Play expect), never on open.
  if (!prefs.geoOff && perm === "granted") startGeo();
  else setGeoUI();
}

/* ---------- Voice: "Jersey spotted" ---------- */
let listening = null, speakingUntil = 0, lastVoice = null;

function speak(text) {
  if (!prefs.speak) return;
  // Ignore the mic while we talk (so we don't log our own voice), until shortly after we finish.
  speakingUntil = Date.now() + 1500 + text.length * 90; // fallback if the end event never comes
  say(text, () => (speakingUntil = Date.now() + 350));
}

function setVoiceUI(on, text) {
  $("#micBtn").setAttribute("aria-pressed", String(!!on));
  $("#micBtn").setAttribute("aria-label", on ? "Stop listening" : "Log plates by voice");
  $("#voiceBar").hidden = !on;
  document.body.classList.toggle("listening", !!on);
  if (text) $("#voiceText").textContent = text;
}

function onHeard(alternatives) {
  if (Date.now() < speakingUntil) return;
  const alts = alternatives.filter((t) => !/\b(logged|already|undone|now in)\b/i.test(t));
  if (!alts.length) return;
  const pick = alts.map((t) => ({ t, p: parseSpeech(t) })).find((x) => x.p.undo || x.p.plates.length || x.p.bonus.length || x.p.where) || { t: alts[0], p: parseSpeech(alts[0]) };
  const { t, p } = pick;
  if (p.undo) {
    if (!lastVoice?.length) { setVoiceUI(true, "Nothing to undo"); return; }
    const names = lastVoice.map(([w, pl]) => (w === "bonus" ? bonusName(data.bonus[pl]) : BY_ABBR[pl].n)).join(", ");
    for (const [w, pl] of lastVoice) w === "bonus" ? removeBonus(pl) : setPair(w, pl, 0);
    lastVoice = null; save(); renderAll();
    setVoiceUI(true, `Undone: ${names}`); speak("Undone"); showToast(`Removed ${names}`);
    return;
  }
  if (p.bonus.length) {
    // "No tag", "Texas temp tag", "government plate": bonus reports, never plates on the board.
    if (p.bonus.some((b) => b.k === "temp" && !b.p)) {
      setVoiceUI(true, `Which state's temp tag? Say it like “Texas temp tag”.`); speak("Which state's temp tag?");
      return;
    }
    const where = p.where || data.current;
    const ids = p.bonus.map((b) => logBonus(b.k, b.p, where));
    lastVoice = [...p.plates.filter((pl) => !isSeen(where, pl)).map((pl) => { toggle(where, pl, null); return [where, pl]; }), ...ids.map((id) => ["bonus", id])];
    const names = lastVoice.map(([w, pl]) => (w === "bonus" ? bonusName(data.bonus[pl]) : BY_ABBR[pl].n));
    setVoiceUI(true, `✓ ${names.join(", ")} in ${BY_ABBR[where].n} · bonus`);
    speak(`${names.join(" and ")}, logged`);
    return;
  }
  if (!p.plates.length && p.where) {
    // "I'm in Ohio": switch the current state (and stop following location).
    if (geoWatch != null) stopGeo();
    data.current = p.where; data.currentAt = Date.now(); save(); renderSpot();
    setVoiceUI(true, `Now spotting in ${BY_ABBR[p.where].n}`); speak(`Now in ${BY_ABBR[p.where].n}`);
    return;
  }
  if (!p.plates.length) { setVoiceUI(true, `Heard “${t}”. Say a state, like “Jersey spotted”.`); return; }
  const where = p.where || data.current;
  const added = [], dupes = [];
  for (const pl of p.plates) {
    if (isSeen(where, pl)) { dupes.push(pl); continue; }
    toggle(where, pl, where === data.current ? grid.querySelector(`[data-a="${pl}"]`) : null);
    added.push([where, pl]);
  }
  if (added.length) lastVoice = added;
  const wn = BY_ABBR[where].n;
  const addNames = added.map(([, pl]) => BY_ABBR[pl].n), dupNames = dupes.map((pl) => BY_ABBR[pl].n);
  const shown = [addNames.length && `✓ ${addNames.join(", ")} in ${wn}`, dupNames.length && `${dupNames.join(", ")} already logged`].filter(Boolean).join(" · ");
  setVoiceUI(true, shown);
  if (!added.length) showToast(`${dupNames.join(", ")} already spotted in ${wn}`);
  speak([addNames.length && `${addNames.join(" and ")}, logged in ${wn}`, dupNames.length && `${dupNames.join(" and ")} already logged`].filter(Boolean).join(". "));
}

function startVoice() {
  if (listening) return;
  setVoiceUI(true, `Listening… say “Jersey spotted”`);
  listening = listen({
    onText: onHeard,
    onState: (on) => { if (!on) { listening = null; setVoiceUI(false); } },
    onError: (err) => {
      listening = null; setVoiceUI(false);
      showToast(err === "not-allowed" || err === "service-not-allowed"
        ? "Microphone is blocked. Allow it for this site in your browser settings."
        : err === "network" ? "Voice needs a connection. Tap plates instead while offline." : "Voice stopped. Tap the mic to try again.");
    },
  });
}
function stopVoice() { listening?.stop(); listening = null; setVoiceUI(false); }

if (voiceSupported()) {
  $("#micBtn").hidden = false;
  $("#micBtn").addEventListener("click", () => (listening ? stopVoice() : startVoice()));
  $("#voiceStop").addEventListener("click", stopVoice);
  $("#prefSpeak").checked = !!prefs.speak;
  $("#prefSpeak").addEventListener("change", (e) => { prefs.speak = e.target.checked; savePrefs(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) stopVoice(); });
} else {
  $("#prefSpeakRow").hidden = true;
  $("#voiceHelp").textContent = "Voice logging needs a browser with speech recognition, like Chrome on Android or Safari on iPhone.";
}

/* ---------- Boot ---------- */
$("#appVersion").textContent = `v${APP_VERSION}`;
renderSpot();
initGeo();
initAccount();
const start = location.hash.slice(1);
if (["atlas", "matrix", "community", "more"].includes(start)) switchTab(start);
