// Progress document shared by the app and the server.
//
// doc = {
//   v: 2,
//   current: "NY", currentAt: ms,
//   seen: { [where]: { [plate]: spottedAtMs } },   // what is marked now
//   mod:  { [where]: { [plate]: changedAtMs } },   // last change to each pair (marks AND un-marks)
//   restores: { [localDayNumber]: usedAtMs },       // missed streak days repaired with a restore
//   bonus: { [id]: { k: "none" | "temp" | "gov", p?: plate, w?: where, t: reportedAtMs, x?: removedAtMs } },
// }
//
// Two copies merge pair by pair: whichever side changed a pair last wins, so an
// un-mark on one device is not undone by an older mark on another.
//
// Bonus reports (a vehicle with no tag at all, a state's temporary tag, or a U.S.
// government plate) are
// separate from the board: XP, streaks, tiers, badges and leaderboards never read
// them. Each report has its own id; once either copy removes one it stays removed.

const ABBRS = new Set("AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" "));

const num = (x) => (Number.isFinite(+x) && +x > 0 ? Math.floor(+x) : 0);

export const BONUS_KINDS = ["none", "temp", "gov"];
export const BONUS_MAX = 1500; // newest kept; keeps a synced document well under the server's size limit
const BONUS_ID = /^[A-Za-z0-9]{6,24}$/;

export function emptyDoc() {
  return { v: 2, current: "", currentAt: 0, seen: {}, mod: {}, restores: {}, bonus: {} };
}

function cleanBonus(list) {
  const out = {};
  const ok = [];
  for (const [id, e] of list) {
    if (!BONUS_ID.test(id) || !e || typeof e !== "object" || !BONUS_KINDS.includes(e.k) || !num(e.t)) continue;
    if (e.k === "temp" && !ABBRS.has(e.p)) continue;
    const o = { k: e.k, t: num(e.t) };
    if (e.k === "temp") o.p = e.p;
    if (ABBRS.has(e.w)) o.w = e.w;
    if (num(e.x)) o.x = num(e.x);
    ok.push([id, o]);
  }
  ok.sort((a, b) => b[1].t - a[1].t || (a[0] < b[0] ? -1 : 1));
  for (const [id, o] of ok.slice(0, BONUS_MAX)) out[id] = o;
  return out;
}

// Accepts v1 ({current, seen}) or v2 documents; drops anything malformed.
export function normalize(d) {
  const out = emptyDoc();
  if (!d || typeof d !== "object") return out;
  if (ABBRS.has(d.current)) { out.current = d.current; out.currentAt = num(d.currentAt); }
  for (const [w, plates] of Object.entries(d.seen || {})) {
    if (!ABBRS.has(w) || !plates || typeof plates !== "object") continue;
    for (const [p, t] of Object.entries(plates)) {
      if (!ABBRS.has(p) || !num(t)) continue;
      (out.seen[w] ||= {})[p] = num(t);
    }
  }
  for (const [w, plates] of Object.entries(d.mod || {})) {
    if (!ABBRS.has(w) || !plates || typeof plates !== "object") continue;
    for (const [p, t] of Object.entries(plates)) {
      if (!ABBRS.has(p) || !num(t)) continue;
      (out.mod[w] ||= {})[p] = num(t);
    }
  }
  for (const [day, t] of Object.entries(d.restores || {})) {
    if (/^\d{4,6}$/.test(day) && num(t)) out.restores[day] = num(t);
  }
  if (d.bonus && typeof d.bonus === "object") out.bonus = cleanBonus(Object.entries(d.bonus));
  // Every marked pair has a change time (v1 documents only had the spotted time).
  for (const [w, plates] of Object.entries(out.seen))
    for (const [p, t] of Object.entries(plates))
      if (!out.mod[w]?.[p]) (out.mod[w] ||= {})[p] = t;
  return out;
}

export function merge(a, b) {
  a = normalize(a); b = normalize(b);
  const out = emptyDoc();
  const pick = b.currentAt > a.currentAt ? b : a;
  out.current = pick.current || a.current || b.current;
  out.currentAt = Math.max(a.currentAt, b.currentAt);

  // Restores only ever get added; keep the earliest use of each.
  for (const [day, t] of [...Object.entries(a.restores), ...Object.entries(b.restores)])
    out.restores[day] = out.restores[day] ? Math.min(out.restores[day], t) : t;

  // Bonus reports: union by id; the first report time is kept, and a removal on
  // either side wins (the latest removal time is kept).
  const bonus = new Map();
  for (const [id, e] of [...Object.entries(a.bonus), ...Object.entries(b.bonus)]) {
    const o = bonus.get(id);
    if (!o) { bonus.set(id, { ...e }); continue; }
    o.t = Math.min(o.t, e.t);
    if (e.x) o.x = Math.max(o.x || 0, e.x);
  }
  out.bonus = cleanBonus([...bonus]);

  const wheres = new Set([...Object.keys(a.mod), ...Object.keys(b.mod)]);
  for (const w of wheres) {
    const plates = new Set([...Object.keys(a.mod[w] || {}), ...Object.keys(b.mod[w] || {})]);
    for (const p of plates) {
      const ma = a.mod[w]?.[p] || 0, mb = b.mod[w]?.[p] || 0;
      const sa = a.seen[w]?.[p] || 0, sb = b.seen[w]?.[p] || 0;
      let m, s;
      if (ma > mb) { m = ma; s = sa; }
      else if (mb > ma) { m = mb; s = sb; }
      else { m = ma; s = sa && sb ? Math.min(sa, sb) : sa || sb; } // tie: marked wins
      (out.mod[w] ||= {})[p] = m;
      if (s) (out.seen[w] ||= {})[p] = s;
    }
  }
  return out;
}
