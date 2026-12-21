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

test("a missed Mon–Wed breaks the streak", () => {
  assert.equal(computeStats(docDays([1, 2]), "UTC", NOW).streak, 2); // Tue, Mon; today (Wed) still open
  assert.equal(computeStats(docDays([2, 3]), "UTC", NOW).streak, 0); // missed Tuesday
});

test("no reset from Thursday morning to Monday night", () => {
  const WED = NOW, MON = NOW + 5 * DAY, TUE = NOW + 6 * DAY;
  const doc = { seen: { NY: { CA: WED } } };
  const mon = computeStats(doc, "UTC", MON);
  assert.equal(mon.streak, 1);                                   // Thu–Sun skipped, still alive
  assert.equal(mon.streakUntil, Date.UTC(2026, 11, 15));         // end of Monday
  assert.equal(computeStats(doc, "UTC", NOW + 3 * DAY).safeUntilMonday, true); // Saturday
  assert.equal(computeStats(doc, "UTC", TUE).streak, 0);         // Monday missed
  // Weekend sightings count toward the streak
  const doc2 = { seen: { NY: { CA: WED, TX: NOW + 3 * DAY } } };
  assert.equal(computeStats(doc2, "UTC", MON).streak, 2);
});

test("deadline after spotting on Wednesday is Monday night", () => {
  assert.equal(computeStats(docDays([0]), "UTC", NOW).streakUntil, Date.UTC(2026, 11, 15));
});

test("restores repair missed days, 3 a month", () => {
  const broken = computeStats(docDays([2, 3]), "UTC", NOW);
  const tue = dayNum(NOW - DAY, "UTC");
  assert.deepEqual(broken.restoreDays, [tue]);
  assert.equal(broken.restoreTo, 2);
  assert.equal(broken.restoresLeft, 3);
  const fixed = computeStats({ ...docDays([2, 3]), restores: { [tue]: NOW } }, "UTC", NOW);
  assert.equal(fixed.streak, 2);
  assert.equal(fixed.restoresLeft, 2);
  // A 4th restore in the same month doesn't count.
  const req = [2, 7, 8, 9].map((o) => dayNum(NOW - o * DAY, "UTC")); // Mon, Wed, Tue, Mon within 14 days
  const r = Object.fromEntries(req.map((d, i) => [d, NOW + i]));
  const s = computeStats({ seen: {}, restores: r }, "UTC", NOW);
  assert.equal(s.restoresLeft, 0);
  // Restores are refused for days older than 14 days or on Thu–Sun.
  const sun = dayNum(NOW - 3 * DAY, "UTC");
  assert.equal(computeStats({ seen: {}, restores: { [sun]: NOW } }, "UTC", NOW).restoresLeft, 3);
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

test("bonus reports never count toward XP, streaks, badges or leaderboards", async () => {
  const { computeStats, bonusStats } = await import("../public/js/stats.js");
  const now = Date.UTC(2026, 11, 16, 18);
  const base = { seen: { NY: { NJ: now - 1000 } } };
  const withBonus = { ...base, bonus: {
    aaa111: { k: "none", w: "NY", t: now - 500 },
    bbb222: { k: "temp", p: "TX", w: "NY", t: now - 400 },
    ccc333: { k: "temp", p: "TX", w: "NJ", t: now - 300 },
    ddd444: { k: "temp", p: "OH", w: "NJ", t: now - 200, x: now - 100 }, // removed
    eee555: { k: "none", t: now - 86400000 * 3 },                          // a different day
    fff666: { k: "gov", w: "VA", t: now - 600 },
  } };
  assert.deepEqual(computeStats(withBonus, "America/New_York", now), computeStats(base, "America/New_York", now));
  const b = bonusStats(withBonus);
  assert.equal(b.none, 2);
  assert.equal(b.temp, 2);
  assert.equal(b.gov, 1);
  assert.deepEqual(b.tempStates, [{ plate: "TX", count: 2 }]);
  assert.deepEqual(b.recent.map((e) => e.id), ["ccc333", "bbb222", "aaa111", "fff666", "eee555"]);
});
