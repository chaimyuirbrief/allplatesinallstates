import { STATES, BY_ABBR, TOTAL } from "./states.js";
import { normalize, merge } from "./merge.js";
import { APP_VERSION } from "./version.js";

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
  data.currentAt = Date.now();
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
    setPair(where, plate, 0);
    showToast(`${BY_ABBR[plate].n} removed`, () => { setPair(where, plate, t); save(); renderAll(); });
  } else {
    setPair(where, plate, Date.now());
    navigator.vibrate?.(15);
    showToast(`${BY_ABBR[plate].n} plate spotted in ${BY_ABBR[where].a}`, () => { setPair(where, plate, 0); save(); renderAll(); });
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
    const incoming = normalize(JSON.parse(await f.text()));
    const keepBoth = confirm("Merge with your current progress?\n\nOK = merge (keep both)\nCancel = replace current progress with the backup");
    for (const s of STATES) {
      const mine = data.seen[s.a] || {}, theirs = incoming.seen[s.a] || {};
      if (keepBoth) {
        for (const [p, t] of Object.entries(theirs)) if (!mine[p] || t < mine[p]) setPair(s.a, p, t);
      } else setState(s.a, theirs);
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
  const old = { ...data.seen[w] };
  setState(w, {});
  save(); renderAll();
  showToast(`${BY_ABBR[w].n} cleared`, () => { setState(w, old); save(); renderAll(); });
});

$("#resetAllBtn").addEventListener("click", () => {
  if (!confirm("Erase ALL progress in every state? Export a backup first if you might want it.")) return;
  const old = structuredClone(data.seen);
  for (const s of STATES) setState(s.a, {});
  save(); renderAll();
  showToast("All progress erased", () => { for (const s of STATES) setState(s.a, old[s.a]); save(); renderAll(); });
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
    const r = await apiCall("PUT", "/api/progress", { doc: data });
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
  $("#acctForm").hidden = !(apiUp && !user) || !$("#acctCode").hidden;
  if (user) $("#acctEmail").textContent = user.email;
}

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
  $("#newPwRow").hidden = purpose !== "reset";
  $("#codeInput").value = "";
  $("#codeInput").focus();
}
function hideCodeStep() {
  $("#acctCode").hidden = true;
  renderAccount();
}

async function signedIn(u) {
  user = u;
  acctMsg("");
  hideCodeStep();
  renderAccount();
  showToast(`Signed in as ${u.email}`);
  await syncNow();
}

function busy(form, on) { form.querySelectorAll("button, input").forEach((el) => (el.disabled = on)); }

$("#acctForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const mode = e.submitter?.value || "login";
  const email = $("#acctEmailInput").value.trim();
  const password = $("#acctPassword").value;
  acctMsg("");
  busy(e.target, true);
  try {
    const r = await apiCall("POST", mode === "signup" ? "/api/signup" : "/api/login", { email, password });
    if (!r.ok) return acctMsg(r.error);
    if (r.needsCode) { showCodeStep(r.email, "verify"); return acctMsg("We emailed you a 6-digit code.", false); }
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
  busy(e.target, true);
  try {
    const r = codePurpose === "reset"
      ? await apiCall("POST", "/api/reset", { email: pendingEmail, code, password: $("#newPw").value })
      : await apiCall("POST", "/api/verify", { email: pendingEmail, code });
    if (!r.ok) return acctMsg(r.error);
    $("#acctPassword").value = ""; $("#newPw").value = "";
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
$("#codeBack").addEventListener("click", () => { acctMsg(""); hideCodeStep(); });

$("#signOutBtn").addEventListener("click", async () => {
  try { await apiCall("POST", "/api/logout", {}); } catch {}
  user = null;
  renderAccount();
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
  if (user) syncNow();
}
window.addEventListener("online", () => (user ? syncNow() : initAccount()));
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && user && Date.now() - lastSync > 60000) syncNow();
});

/* ---------- Boot ---------- */
$("#appVersion").textContent = `v${APP_VERSION}`;
renderSpot();
initAccount();
const start = location.hash.slice(1);
if (["atlas", "matrix", "more"].includes(start)) switchTab(start);
