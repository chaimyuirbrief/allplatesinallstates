import test from "node:test";
import assert from "node:assert/strict";
import { computeStats, tierFor, weekInfo, dayNum } from "../public/js/stats.js";

const DAY = 864e5;
const NOW = Date.UTC(2026, 11, 9, 18, 0); // Wed 2026-12-09 18:00 UTC
const ST = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" ");
// One sighting per given day offset (0 = today), in NY with different plates.
const docDays = (offsets) => ({ seen: { NY: Object.fromEntries(offsets.map((o, i) => [ST[i], NOW - o * DAY])) } });

test("streak counts consecutive days ending today", () => {
  const s = computeStats(docDays([0, 1, 2]), "UTC", NOW);
  assert.equal(s.streak, 3); assert.equal(s.doneToday, true);
});

test("streak alive if last spotted yesterday, dead after a missed day without freezes", () => {
  assert.equal(computeStats(docDays([1, 2]), "UTC", NOW).streak, 2);
  assert.equal(computeStats(docDays([2, 3]), "UTC", NOW).streak, 0);
});

test("7-day streak earns a freeze that covers one missed day", () => {
  const days = [9, 8, 7, 6, 5, 4, 3]; // 7 days, then missed day 2, spotted day 1
  const s = computeStats(docDays([...days, 1]), "UTC", NOW);
  assert.equal(s.streak, 8);
  assert.equal(s.best, 8);
  assert.equal(s.freezes, 0);
  const s2 = computeStats(docDays(days), "UTC", NOW); // last spotted 3 days ago: 2 missed, only 1 freeze
  assert.equal(s2.streak, 0);
});

test("streak deadline is end of tomorrow when spotted today", () => {
  const s = computeStats(docDays([0]), "UTC", NOW);
  assert.equal(s.streakUntil, Date.UTC(2026, 11, 11));
});

test("time zone decides the day", () => {
  // 03:00 UTC is still the previous evening in New York
  const t = Date.UTC(2026, 11, 9, 3);
  assert.equal(dayNum(t, "UTC") - dayNum(t, "America/New_York"), 1);
});

test("tiers", () => {
  assert.equal(tierFor(0).id, "permit");
  assert.equal(tierFor(25).id, "tripper");
  assert.equal(tierFor(2499).id, "legend");
  assert.equal(tierFor(2500).id, "hof");
});

test("xp, weekly xp and completed states", () => {
  const all = Object.fromEntries(ST.map((p) => [p, NOW - 10 * DAY]));
  const doc = { seen: { TX: all, NY: { CA: NOW - DAY } } };
  const s = computeStats(doc, "UTC", NOW);
  assert.equal(s.sightings, 51);
  assert.equal(s.statesComplete, 1);
  assert.equal(s.xp, 51 * 10 + 500);
  assert.equal(s.weekXp, 10); // only the CA plate is this week (week starts Mon 12-07)
  assert.equal(weekInfo(NOW).key, "2026-12-07");
  assert.ok(s.badges.includes("full") && s.badges.includes("ten") && s.badges.includes("first"));
});

test("badges: Aloha, Rare Pair; future timestamps ignored", () => {
  const s = computeStats({ seen: { NY: { HI: NOW, AK: NOW }, OH: { CA: NOW + 5 * DAY } } }, "UTC", NOW);
  assert.ok(s.badges.includes("aloha") && s.badges.includes("north") && s.badges.includes("rarepair"));
  assert.equal(s.sightings, 2);
});

import { detailedStats } from "../public/js/stats.js";
test("detailed stats: combos %, coverage, regions, best day", () => {
  const doc = { seen: { NY: { CA: NOW, TX: NOW, NY: NOW - DAY }, NJ: { CA: NOW } } };
  const s = detailedStats(doc, "UTC", NOW);
  assert.equal(s.combos, 4);
  assert.equal(s.pct, 4 / 2500);
  assert.equal(s.plateCover.CA, 2);
  assert.equal(s.platesCovered, 3);
  assert.equal(s.mostCovered[0].plate, "CA");
  assert.equal(s.bestDay.count, 3);
  assert.equal(s.daysActive, 2);
  assert.equal(s.homePlate, 1);
  assert.equal(s.regions.Northeast.seen, 4);
  assert.equal(s.rare.length, 3); // NY-in-NY excluded
});
