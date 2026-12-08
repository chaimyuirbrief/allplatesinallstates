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
