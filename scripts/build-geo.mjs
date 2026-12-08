// Builds public/data/states.geo.json from the US Census cartographic boundary file.
//   curl -LO https://www2.census.gov/geo/tiger/GENZ2024/shp/cb_2024_us_state_5m.zip && unzip it
//   npm i --no-save shapefile && node scripts/build-geo.mjs path/to/cb_2024_us_state_5m.shp
// Output: { v, states: { NJ: { b: [minLon,minLat,maxLon,maxLat], r: [[lon*1000,lat*1000, ...], ...] } } }
// Rings are simplified (Douglas–Peucker, ~250 m), tiny islands dropped, and rounded to 0.001° (~100 m).
import { open } from "shapefile";
import { writeFileSync } from "node:fs";

const FIFTY = new Set("AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" "));
const TOL = 0.0025;      // ~250 m
const MIN_RING = 0.03;   // drop islands smaller than ~3 km across (the nearest-state fallback covers them)

function dp(pts, tol) {
  if (pts.length < 4) return pts;
  const keep = new Uint8Array(pts.length); keep[0] = keep[pts.length - 1] = 1;
  const stack = [[0, pts.length - 1]];
  while (stack.length) {
    const [a, b] = stack.pop();
    const [ax, ay] = pts[a], [bx, by] = pts[b];
    const dx = bx - ax, dy = by - ay, len = Math.hypot(dx, dy);
    let max = 0, idx = -1;
    for (let i = a + 1; i < b; i++) {
      // A closed ring starts and ends on the same point: use distance to it.
      const d = len < 1e-12 ? Math.hypot(pts[i][0] - ax, pts[i][1] - ay) : Math.abs(dy * (pts[i][0] - ax) - dx * (pts[i][1] - ay)) / len;
      if (d > max) { max = d; idx = i; }
    }
    if (max > tol) { keep[idx] = 1; stack.push([a, idx], [idx, b]); }
  }
  return pts.filter((_, i) => keep[i]);
}

const src = await open(process.argv[2]);
const out = {};
for (let r = await src.read(); !r.done; r = await src.read()) {
  const ab = r.value.properties.STUSPS;
  if (!FIFTY.has(ab)) continue;
  const g = r.value.geometry;
  const polys = g.type === "Polygon" ? [g.coordinates] : g.coordinates;
  const rings = [];
  let b = [180, 90, -180, -90];
  for (const poly of polys) for (const ring of poly) {
    // Alaska's Aleutians cross 180°: shift east-longitude points to negative.
    const pts = dp(ring.map(([x, y]) => [x > 0 ? x - 360 : x, y]), TOL);
    if (pts.length < 4) continue;
    const xs = pts.map((p) => p[0]), ys = pts.map((p) => p[1]);
    if (Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys)) < MIN_RING) continue;
    const flat = [];
    for (const [x, y] of pts) {
      flat.push(Math.round(x * 1000), Math.round(y * 1000));
      b = [Math.min(b[0], x), Math.min(b[1], y), Math.max(b[2], x), Math.max(b[3], y)];
    }
    rings.push(flat);
  }
  out[ab] = { b: b.map((v) => Math.round(v * 1000) / 1000), r: rings };
}
const json = JSON.stringify({ v: 1, source: "US Census Bureau cb_2024_us_state_5m", states: out });
writeFileSync(new URL("../public/data/states.geo.json", import.meta.url), json);
console.log(Object.keys(out).length, "states,", (json.length / 1024).toFixed(0), "KiB");
