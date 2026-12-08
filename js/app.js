import { STATES, BY_ABBR, TOTAL } from "./states.js";

/* ------------------------------------------------------------------ *
 * Storage
 * data = { v: 1, current: "NY", seen: { [where]: { [plate]: epochMs } } }
 * ------------------------------------------------------------------ */
const KEY = "allplates.v1";

function load() {
  try {
    const d = JSON.parse(localStorage.getItem(KEY));
    if (d && d.seen) return sanitize(d);
  } catch {}
  return { v: 1, current: "", seen: {} };
}
function sanitize(d) {
  const out = { v: 1, current: BY_ABBR[d.current] ? d.current : "", seen: {} };
  for (const [where, plates] of Object.entries(d.seen || {})) {
    if (!BY_ABBR[where] || typeof plates !== "object" || !plates) continue;
    for (const [p, t] of Object.entries(plates)) {
      if (!BY_ABBR[p]) continue;
      (out.seen[where] ||= {})[p] = Number(t) || Date.now();
    }
  }
  return out;
}
function save() {
  localStorage.setItem(KEY, JSON.stringify(data));
}

let data = load();
if (!data.current) data.current = guessState();

// Ask the browser to keep our data even under storage pressure (iOS evicts otherwise).
navigator.storage?.persist?.().catch(() => {});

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
  save();
  renderSpot();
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
  if (was) {
    const t = data.seen[where][plate];
    delete data.seen[where][plate];
    if (!Object.keys(data.seen[where]).length) delete data.seen[where];
    showToast(`${BY_ABBR[plate].n} removed`, () => {
      (data.seen[where] ||= {})[plate] = t;
      save(); renderAll();
    });
  } else {
    (data.seen[where] ||= {})[plate] = Date.now();
    navigator.vibrate?.(15);
    showToast(`${BY_ABBR[plate].n} plate spotted in ${BY_ABBR[where].a}`, () => {
      delete data.seen[where][plate];
      if (!Object.keys(data.seen[where]).length) delete data.seen[where];
      save(); renderAll();
    });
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
}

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
  let total = 0, complete = 0, started = 0;
  const rows = STATES.map((s) => {
    const n = countIn(s.a);
    total += n;
    if (n === TOTAL) complete++;
    if (n > 0) started++;
    return { s, n };
  });
  $("#statSightings").textContent = total.toLocaleString();
  $("#statComplete").textContent = complete;
  $("#statStarted").textContent = started;
  $("#bigbarFill").style.width = (total / (TOTAL * TOTAL)) * 100 + "%";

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

$("#atlasList").addEventListener("click", (e) => {
  const b = e.target.closest("[data-go]");
  if (b) goSpot(b.dataset.go);
});

function goSpot(a) {
  data.current = a;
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
  if (name === "atlas") renderAtlas();
  if (name === "matrix") renderMatrix();
  history.replaceState(null, "", name === "spot" ? location.pathname : `#${name}`);
}
$$("[data-tab]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));

function renderAll() {
  renderSpot();
  const active = $$(".view").find((v) => !v.hidden)?.dataset.view;
  if (active === "atlas") renderAtlas();
  if (active === "matrix") renderMatrix();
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
    const incoming = sanitize(JSON.parse(await f.text()));
    const merge = confirm("Merge with your current progress?\n\nOK = merge (keep both)\nCancel = replace current progress with the backup");
    if (merge) {
      for (const [w, plates] of Object.entries(incoming.seen))
        for (const [p, t] of Object.entries(plates)) {
          const cur = data.seen[w]?.[p];
          (data.seen[w] ||= {})[p] = cur ? Math.min(cur, t) : t;
        }
    } else {
      data = { ...incoming, current: incoming.current || data.current };
    }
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
  const old = data.seen[w];
  delete data.seen[w];
  save(); renderAll();
  showToast(`${BY_ABBR[w].n} cleared`, () => { data.seen[w] = old; save(); renderAll(); });
});

$("#resetAllBtn").addEventListener("click", () => {
  if (!confirm("Erase ALL progress in every state? Export a backup first if you might want it.")) return;
  const old = data.seen;
  data.seen = {};
  save(); renderAll();
  showToast("All progress erased", () => { data.seen = old; save(); renderAll(); });
});

/* ---------- Install (Android prompt + iOS hint) ---------- */
let deferredPrompt;
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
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

/* ---------- Boot ---------- */
renderSpot();
const start = location.hash.slice(1);
if (["atlas", "matrix", "more"].includes(start)) switchTab(start);
