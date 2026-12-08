// Progress document shared by the app and the server.
//
// doc = {
//   v: 2,
//   current: "NY", currentAt: ms,
//   seen: { [where]: { [plate]: spottedAtMs } },   // what is marked now
//   mod:  { [where]: { [plate]: changedAtMs } },   // last change to each pair (marks AND un-marks)
// }
//
// Two copies merge pair by pair: whichever side changed a pair last wins, so an
// un-mark on one device is not undone by an older mark on another.

const ABBRS = new Set("AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" "));

const num = (x) => (Number.isFinite(+x) && +x > 0 ? Math.floor(+x) : 0);

export function emptyDoc() {
  return { v: 2, current: "", currentAt: 0, seen: {}, mod: {} };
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
