// Game stats derived from a progress document: XP, tiers, streaks, weekly XP, badges.
// Shared by the app (local display) and the Worker (leaderboards), so both agree.
import { normalize } from "./merge.js";

export const XP_PER_SIGHTING = 10;
export const XP_PER_STATE = 500;
const TOTAL = 50;
const DAY = 864e5;

// Tiers by total sightings (out of 2,500).
export const TIERS = [
  { id: "permit",  name: "Learner's Permit", min: 0,    color: "#8b95a3", icon: "🚗" },
  { id: "tripper", name: "Road Tripper",     min: 25,   color: "#c98a4b", icon: "🧭" },
  { id: "cruiser", name: "Highway Cruiser",  min: 100,  color: "#c9d1d9", icon: "🛣️" },
  { id: "ace",     name: "Interstate Ace",   min: 250,  color: "#f4c430", icon: "⭐" },
  { id: "xc",      name: "Cross-Country",    min: 500,  color: "#5fd4c0", icon: "🗺️" },
  { id: "coast",   name: "Coast to Coast",   min: 1000, color: "#7fb6ff", icon: "🌊" },
  { id: "legend",  name: "Plate Legend",     min: 1750, color: "#c77dff", icon: "💎" },
  { id: "hof",     name: "Hall of Fame",     min: 2500, color: "#ff6b6b", icon: "👑" },
];
export function tierFor(sightings) {
  let t = TIERS[0];
  for (const x of TIERS) if (sightings >= x.min) t = x;
  return t;
}

const WEST = ["WA", "OR", "CA"];
const EAST = ["ME", "NH", "MA", "RI", "CT", "NY", "NJ", "DE", "MD", "VA", "NC", "SC", "GA", "FL"];

export const BADGES = [
  { id: "first",     icon: "🚘", name: "First Plate",       desc: "Spot your first plate." },
  { id: "ten",       icon: "🔟", name: "Ten Spot",          desc: "Spot 10 plates." },
  { id: "century",   icon: "💯", name: "Century",           desc: "Spot 100 plates." },
  { id: "rush",      icon: "⏱️", name: "Rush Hour",         desc: "Spot 25 plates in one day." },
  { id: "aloha",     icon: "🌺", name: "Aloha!",            desc: "Spot a Hawaii plate outside Hawaii." },
  { id: "north",     icon: "🐻", name: "North to Alaska",   desc: "Spot an Alaska plate outside Alaska." },
  { id: "rarepair",  icon: "🦄", name: "Rare Pair",         desc: "Spot Hawaii and Alaska plates in the same state." },
  { id: "full",      icon: "✅", name: "Full Plate",        desc: "Spot all 50 plates in one state." },
  { id: "five",      icon: "🖐️", name: "High Five",         desc: "Complete 5 states." },
  { id: "seatosea",  icon: "🌅", name: "Sea to Shining Sea", desc: "Complete a West Coast and an East Coast state." },
  { id: "explorer",  icon: "🧳", name: "Explorer",          desc: "Spot plates in 10 different states." },
  { id: "everywhere",icon: "🇺🇸", name: "Everywhere",        desc: "Spot plates in all 50 states." },
  { id: "streak7",   icon: "🔥", name: "Week Warrior",      desc: "Reach a 7-day streak." },
  { id: "streak30",  icon: "🌶️", name: "Month of Miles",    desc: "Reach a 30-day streak." },
  { id: "streak100", icon: "☄️", name: "Unstoppable",       desc: "Reach a 100-day streak." },
  { id: "hof",       icon: "👑", name: "The Whole Board",   desc: "All 2,500. Every plate in every state." },
];

/* ---------- time zones ---------- */
const fmts = new Map();
function fmt(tz) {
  if (!fmts.has(tz)) {
    let f;
    try { f = new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }); }
    catch { f = new Intl.DateTimeFormat("en-CA", { timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }); }
    fmts.set(tz, f);
  }
  return fmts.get(tz);
}
function wall(ts, tz) {
  const p = Object.fromEntries(fmt(tz).formatToParts(ts).map((x) => [x.type, x.value]));
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second);
}
export function validTz(tz) {
  try { new Intl.DateTimeFormat("en-US", { timeZone: tz }); return typeof tz === "string" && tz.length < 64; } catch { return false; }
}
// Local calendar day number (days since 1970-01-01 in that zone).
export const dayNum = (ts, tz) => Math.floor(wall(ts, tz) / DAY);
// The UTC instant a local day begins.
function dayStart(n, tz) {
  let t = n * DAY;
  for (let i = 0; i < 2; i++) t = n * DAY - (wall(t, tz) - t);
  return t;
}

/* ---------- weeks (global, Monday 00:00 UTC) ---------- */
export function weekInfo(now = Date.now()) {
  const d = Math.floor(now / DAY);
  const start = (d - ((d + 3) % 7)) * DAY; // 1970-01-01 was a Thursday
  return { key: new Date(start).toISOString().slice(0, 10), start, end: start + 7 * DAY };
}

/* ---------- streaks ---------- */
// The streak counts the days you spot at least one plate. Only Monday, Tuesday and
// Wednesday are required: from Thursday morning to Monday night a streak never resets.
// A missed Mon–Wed can be repaired with a restore: 3 a month, used within 14 days.
export const RESTORES_PER_MONTH = 3;
const RESTORE_WINDOW = 14;
export const weekday = (n) => (n + 4) % 7;            // 0 Sunday … 6 Saturday (day 0 was a Thursday)
export const isRequired = (n) => { const w = weekday(n); return w >= 1 && w <= 3; };
const monthOf = (n) => new Date(n * DAY).toISOString().slice(0, 7);

function validRestores(restores, tz, today) {
  const byMonth = new Map(), ok = new Set();
  const list = Object.entries(restores || {}).map(([day, t]) => [+day, t]).sort((x, y) => x[1] - y[1]);
  for (const [day, t] of list) {
    const used = dayNum(t, tz);
    if (!isRequired(day) || day > today || used <= day || used - day > RESTORE_WINDOW || used > today + 1) continue;
    const m = monthOf(used), n = byMonth.get(m) || 0;
    if (n >= RESTORES_PER_MONTH) continue;
    byMonth.set(m, n + 1);
    ok.add(day);
  }
  return { ok, usedThisMonth: byMonth.get(monthOf(today)) || 0 };
}

function walk(active, restored, today) {
  let streak = 0, best = 0;
  if (!active.length) return { streak, best };
  const set = new Set(active);
  for (let n = active[0]; n <= today; n++) {
    if (set.has(n)) { streak++; best = Math.max(best, streak); }
    else if (n < today && isRequired(n) && !restored.has(n)) streak = 0;
  }
  return { streak, best };
}

export function streakInfo(days, restores, tz, now) {
  const today = dayNum(now, tz);
  const active = [...days.keys()].filter((n) => n <= today).sort((x, y) => x - y);
  const { ok: restored, usedThisMonth } = validRestores(restores, tz, today);
  const { streak, best } = walk(active, restored, today);
  const doneToday = active.at(-1) === today;
  const restoresLeft = Math.max(0, RESTORES_PER_MONTH - usedThisMonth);
  let streakUntil = 0, safe = false;
  if (streak > 0) {
    let n = doneToday ? today + 1 : today;
    while (!isRequired(n) || restored.has(n)) n++;
    streakUntil = dayStart(n + 1, tz);
    safe = !isRequired(today) && !doneToday;
  }
  // A broken streak can be restored: the missed required days since the last sighting.
  let restoreDays = [], restoreTo = 0;
  if (streak === 0 && active.length) {
    const last = active.at(-1);
    const missed = [];
    for (let n = last + 1; n < today; n++) if (isRequired(n) && !restored.has(n)) missed.push(n);
    if (missed.length && missed.length <= restoresLeft && today - missed[0] <= RESTORE_WINDOW) {
      const would = walk(active, new Set([...restored, ...missed]), today).streak;
      if (would > 0) { restoreDays = missed; restoreTo = would; }
    }
  }
  return { streak, best, doneToday, streakUntil, safe, restoresLeft, restoreDays, restoreTo };
}

/* ---------- main ---------- */
export function computeStats(doc, tz = "UTC", now = Date.now()) {
  const d = normalize(doc);
  if (!validTz(tz)) tz = "UTC";
  const week = weekInfo(now);
  const cap = now + DAY; // ignore timestamps from the future

  let sightings = 0, statesComplete = 0, statesStarted = 0, weekSightings = 0, weekStates = 0;
  const days = new Map(); // day -> count
  const completed = [];
  for (const [w, plates] of Object.entries(d.seen)) {
    const ts = Object.values(plates).filter((t) => t <= cap);
    if (!ts.length) continue;
    statesStarted++;
    sightings += ts.length;
    for (const t of ts) {
      if (t >= week.start) weekSightings++;
      const n = dayNum(t, tz);
      days.set(n, (days.get(n) || 0) + 1);
    }
    if (ts.length === TOTAL) {
      statesComplete++;
      completed.push(w);
      if (Math.max(...ts) >= week.start) weekStates++;
    }
  }

  // Streak (see streakInfo): days with a sighting, kept alive Thursday through Monday.
  const today = dayNum(now, tz);
  const st = streakInfo(days, d.restores, tz, now);
  const { streak, best, doneToday, streakUntil } = st;
  const ctx = { d, sightings, statesComplete, statesStarted, completed, best, maxDay: Math.max(0, ...days.values()) };
  const badges = BADGES.filter((b) => earned(b.id, ctx)).map((b) => b.id);

  const tier = tierFor(sightings);
  const next = TIERS[TIERS.indexOf(tier) + 1] || null;
  return {
    sightings, statesComplete, statesStarted,
    xp: sightings * XP_PER_SIGHTING + statesComplete * XP_PER_STATE,
    weekXp: weekSightings * XP_PER_SIGHTING + weekStates * XP_PER_STATE,
    weekKey: week.key, weekEnds: week.end,
    streak, best, doneToday, streakUntil,
    restoresLeft: st.restoresLeft, restoreDays: st.restoreDays, restoreTo: st.restoreTo, safeUntilMonday: st.safe,
    tier, next, toNext: next ? next.min - sightings : 0,
    badges,
  };
}

function earned(id, c) {
  const seen = (w, p) => !!c.d.seen[w]?.[p];
  const outside = (p) => Object.keys(c.d.seen).some((w) => w !== p && seen(w, p));
  switch (id) {
    case "first": return c.sightings >= 1;
    case "ten": return c.sightings >= 10;
    case "century": return c.sightings >= 100;
    case "rush": return c.maxDay >= 25;
    case "aloha": return outside("HI");
    case "north": return outside("AK");
    case "rarepair": return Object.keys(c.d.seen).some((w) => seen(w, "HI") && seen(w, "AK"));
    case "full": return c.statesComplete >= 1;
    case "five": return c.statesComplete >= 5;
    case "seatosea": return c.completed.some((w) => WEST.includes(w)) && c.completed.some((w) => EAST.includes(w));
    case "explorer": return c.statesStarted >= 10;
    case "everywhere": return c.statesStarted >= 50;
    case "streak7": return c.best >= 7;
    case "streak30": return c.best >= 30;
    case "streak100": return c.best >= 100;
    case "hof": return c.sightings >= 2500;
  }
  return false;
}

/* ---------- detailed stats (the Stats screen) ---------- */
const ALL = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" ");
export const REGIONS = {
  Northeast: ["CT", "ME", "MA", "NH", "RI", "VT", "NJ", "NY", "PA"],
  Midwest: ["IL", "IN", "MI", "OH", "WI", "IA", "KS", "MN", "MO", "NE", "ND", "SD"],
  South: ["DE", "FL", "GA", "MD", "NC", "SC", "VA", "WV", "AL", "KY", "MS", "TN", "AR", "LA", "OK", "TX"],
  West: ["AZ", "CO", "ID", "MT", "NV", "NM", "UT", "WY", "AK", "CA", "HI", "OR", "WA"],
};

export function detailedStats(doc, tz = "UTC", now = Date.now()) {
  const d = normalize(doc);
  if (!validTz(tz)) tz = "UTC";
  const cap = now + DAY;
  const base = computeStats(d, tz, now);
  const plateCover = Object.fromEntries(ALL.map((p) => [p, 0]));  // in how many states each plate was seen
  const perState = Object.fromEntries(ALL.map((w) => [w, 0]));    // plates seen while in each state
  const days = new Map(), weekday = Array(7).fill(0), hours = Array(24).fill(0);
  let first = Infinity, last = 0;
  const pairs = [];
  for (const [w, plates] of Object.entries(d.seen)) {
    for (const [p, t] of Object.entries(plates)) {
      if (t > cap) continue;
      plateCover[p]++; perState[w]++;
      pairs.push([w, p, t]);
      first = Math.min(first, t); last = Math.max(last, t);
      const local = wall(t, tz);
      const n = Math.floor(local / DAY);
      days.set(n, (days.get(n) || 0) + 1);
      weekday[new Date(local).getUTCDay()]++;
      hours[new Date(local).getUTCHours()]++;
    }
  }
  const total = base.sightings;
  let bestDay = null;
  for (const [n, c] of days) if (!bestDay || c > bestDay.count) bestDay = { day: n * DAY, count: c };
  const today = dayNum(now, tz);
  const in30 = [...days].filter(([n]) => n > today - 30).reduce((a, [, c]) => a + c, 0);
  const in7 = [...days].filter(([n]) => n > today - 7).reduce((a, [, c]) => a + c, 0);
  const pace = in30 / 30; // sightings per day, last 30 days
  const left = 2500 - total;
  const covered = ALL.filter((p) => plateCover[p] > 0).length;
  const byCover = ALL.map((p) => ({ plate: p, states: plateCover[p] }));
  const mostCovered = [...byCover].sort((a, b) => b.states - a.states || a.plate.localeCompare(b.plate)).slice(0, 5);
  const leastCovered = [...byCover].sort((a, b) => a.states - b.states || a.plate.localeCompare(b.plate)).slice(0, 5);
  // Rarest finds: the pairs whose plate you've seen in the fewest states.
  const rare = pairs.map(([w, p, t]) => ({ where: w, plate: p, t, cover: plateCover[p] }))
    .filter((x) => x.where !== x.plate)
    .sort((a, b) => a.cover - b.cover || b.t - a.t).slice(0, 5);
  const regions = Object.fromEntries(Object.entries(REGIONS).map(([name, st]) => {
    const seen = st.reduce((a, w) => a + perState[w], 0);
    return [name, { seen, total: st.length * 50, pct: seen / (st.length * 50) }];
  }));
  const homePlate = ALL.filter((w) => d.seen[w]?.[w]).length; // own state's plate spotted in that state
  return {
    ...base,
    pct: total / 2500,
    combos: total, combosLeft: left,
    statesVisited: base.statesStarted,
    platesCovered: covered,                       // distinct plates seen anywhere
    plateCover, perState,
    mostCovered, leastCovered, rare,
    daysActive: days.size,
    first: Number.isFinite(first) ? first : null, last: last || null,
    bestDay, avgPerActiveDay: days.size ? total / days.size : 0,
    last7: in7, last30: in30,
    pace, etaDays: pace > 0 ? Math.ceil(left / pace) : null,
    weekday, hours,
    regions, homePlate,
  };
}

/* ---------- bonus reports (never part of XP, streaks, badges or leaderboards) ---------- */
// No-tag vehicles, temporary tags and U.S. government plates. computeStats() above doesn't read doc.bonus,
// so the leaderboards (which use computeStats on the server) can't count them.
export function bonusStats(doc) {
  const d = normalize(doc);
  const live = Object.entries(d.bonus)
    .filter(([, e]) => !e.x)
    .map(([id, e]) => ({ id, ...e }))
    .sort((a, b) => b.t - a.t);
  const tempBy = {};
  let none = 0, temp = 0, gov = 0;
  for (const e of live) {
    if (e.k === "none") none++;
    else if (e.k === "gov") gov++;
    else { temp++; tempBy[e.p] = (tempBy[e.p] || 0) + 1; }
  }
  const tempStates = Object.entries(tempBy)
    .map(([plate, count]) => ({ plate, count }))
    .sort((a, b) => b.count - a.count || a.plate.localeCompare(b.plate));
  return { total: live.length, none, temp, gov, tempStates, recent: live.slice(0, 10) };
}
