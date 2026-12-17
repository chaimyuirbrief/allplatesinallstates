import test from "node:test";
import assert from "node:assert/strict";
import { merge, normalize } from "../public/js/merge.js";

test("v1 documents migrate with change times", () => {
  const d = normalize({ v: 1, current: "NY", seen: { NY: { CA: 100 }, XX: { CA: 1 }, NJ: { ZZ: 5 } } });
  assert.deepEqual(d.seen, { NY: { CA: 100 } });
  assert.deepEqual(d.mod, { NY: { CA: 100 } });
  assert.equal(d.current, "NY");
});

test("later un-mark beats earlier mark", () => {
  const phone = { seen: {}, mod: { NY: { CA: 200 } } };          // removed at 200
  const laptop = { seen: { NY: { CA: 100 } }, mod: { NY: { CA: 100 } } };
  assert.deepEqual(merge(phone, laptop).seen, {});
  assert.deepEqual(merge(laptop, phone).seen, {});
});

test("later mark beats earlier un-mark and union of different pairs", () => {
  const a = { seen: { NY: { CA: 300 } }, mod: { NY: { CA: 300, TX: 50 } } };
  const b = { seen: { NJ: { PA: 10 } }, mod: { NY: { CA: 200 }, NJ: { PA: 10 } } };
  const m = merge(a, b);
  assert.deepEqual(m.seen, { NY: { CA: 300 }, NJ: { PA: 10 } });
});

test("newest current location wins", () => {
  const m = merge({ current: "NY", currentAt: 5 }, { current: "OH", currentAt: 9 });
  assert.equal(m.current, "OH");
});

test("merge is idempotent", () => {
  const a = { current: "TX", currentAt: 3, seen: { TX: { AK: 7 } }, mod: { TX: { AK: 7, AL: 9 } } };
  assert.deepEqual(merge(a, a), normalize(a));
  assert.deepEqual(merge(merge(a, {}), a), normalize(a));
});

test("restores merge as a union, keeping the earliest use", async () => {
  const { merge } = await import("../public/js/merge.js");
  const m = merge({ restores: { 20431: 5, 20432: 9 } }, { restores: { 20431: 3, 20440: 7 } });
  assert.deepEqual(m.restores, { 20431: 3, 20432: 9, 20440: 7 });
});

test("bonus reports: invalid entries dropped, removals win, first report time kept", () => {
  const d = normalize({ bonus: {
    abc123: { k: "none", w: "NY", t: 10 },
    def456: { k: "temp", p: "TX", w: "OK", t: 20 },
    bad: { k: "none", t: 5 },                  // id too short
    ghi789: { k: "temp", t: 5 },               // temp tag with no state
    jkl012: { k: "plate", p: "TX", t: 5 },     // unknown kind
    mno345: { k: "none", w: "ZZ", t: 7 },      // bad where is dropped, report kept
    stu901: { k: "gov", p: "TX", w: "VA", t: 8 }, // government plates have no issuing state
  } });
  assert.deepEqual(d.bonus, {
    abc123: { k: "none", w: "NY", t: 10 },
    def456: { k: "temp", p: "TX", w: "OK", t: 20 },
    mno345: { k: "none", t: 7 },
    stu901: { k: "gov", w: "VA", t: 8 },
  });
  const phone = { bonus: { abc123: { k: "none", t: 10, x: 50 } } };
  const laptop = { bonus: { abc123: { k: "none", t: 10 }, pqr678: { k: "temp", p: "FL", t: 30 } } };
  for (const m of [merge(phone, laptop), merge(laptop, phone)]) {
    assert.equal(m.bonus.abc123.x, 50);
    assert.deepEqual(m.bonus.pqr678, { k: "temp", p: "FL", t: 30 });
  }
  const a = { bonus: { abc123: { k: "none", t: 10 } } };
  assert.deepEqual(merge(a, a), normalize(a));
});

test("bonus reports are capped, keeping the newest", async () => {
  const { BONUS_MAX } = await import("../public/js/merge.js");
  const bonus = {};
  for (let i = 1; i <= BONUS_MAX + 5; i++) bonus[`id${String(i).padStart(6, "0")}`] = { k: "none", t: i };
  const d = normalize({ bonus });
  assert.equal(Object.keys(d.bonus).length, BONUS_MAX);
  assert.ok(!d.bonus.id000001 && d.bonus[`id${String(BONUS_MAX + 5).padStart(6, "0")}`]);
});
