// Which of the 50 states is a point in? Runs entirely on the device:
// coordinates are never sent anywhere. Boundaries: public/data/states.geo.json
// (US Census cartographic boundaries, simplified; see scripts/build-geo.mjs).

const NEAR = 0.05; // ~5 km: on a bridge, a lake or a dropped island, take the nearest state within this

let geo = null, loading = null;

export function loadGeo(url = "/data/states.geo.json") {
  if (geo) return Promise.resolve(geo);
  return (loading ||= fetch(url).then((r) => {
    if (!r.ok) throw new Error("boundaries " + r.status);
    return r.json();
  }).then((g) => (geo = g)).finally(() => (loading = null)));
}

export function setGeo(g) { geo = g; }

// Even-odd test over every ring of a state (handles islands and holes).
function inside(rings, x, y) {
  let c = false;
  for (const r of rings) {
    for (let i = 0, j = r.length - 2; i < r.length; j = i, i += 2) {
      const yi = r[i + 1], yj = r[j + 1];
      if ((yi > y) !== (yj > y) && x < ((r[j] - r[i]) * (y - yi)) / (yj - yi) + r[i]) c = !c;
    }
  }
  return c;
}

function distSq(rings, x, y) {
  let best = Infinity;
  for (const r of rings) {
    for (let i = 0, j = r.length - 2; i < r.length; j = i, i += 2) {
      const ax = r[j], ay = r[j + 1], bx = r[i], by = r[i + 1];
      const dx = bx - ax, dy = by - ay, L = dx * dx + dy * dy;
      const t = L ? Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / L)) : 0;
      const ex = ax + t * dx - x, ey = ay + t * dy - y;
      best = Math.min(best, ex * ex + ey * ey);
    }
  }
  return best;
}

// Returns a state abbreviation, or null when the point isn't in (or within ~5 km of) one of the 50.
export function stateAt(lat, lon, g = geo) {
  if (!g || !Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  if (lon > 0) lon -= 360; // Aleutians, stored west of -180
  const x = lon * 1000, y = lat * 1000;
  let near = null, nearD = (NEAR * 1000) ** 2;
  for (const [ab, s] of Object.entries(g.states)) {
    const [x0, y0, x1, y1] = s.b;
    if (lon < x0 - NEAR || lon > x1 + NEAR || lat < y0 - NEAR || lat > y1 + NEAR) continue;
    if (lon >= x0 && lon <= x1 && lat >= y0 && lat <= y1 && inside(s.r, x, y)) return ab;
    const d = distSq(s.r, x, y);
    if (d < nearD) { nearD = d; near = ab; }
  }
  return near;
}
