// The road-name filter behind the Community Guidelines.
import { test } from "node:test";
import assert from "node:assert/strict";
import { nameProblem } from "../src/moderation.js";

test("clean names pass, including words that contain blocked fragments", () => {
  for (const n of ["PlateHunter_NJ", "RoadTripMom", "Peacock_Fan", "Dickens42", "ClassicCars", "Scunthorpe", "Grape_Ape", "MassachusettsMike", "Titan_77", "Tycoon"])
    assert.equal(nameProblem(n), null, n);
});

test("profanity and slurs are blocked, including look-alike spellings", () => {
  for (const n of ["fuck_this", "F_U_C_K_3R", "sh1tposter", "fuuuuck", "b1tch_please", "big_ass", "SexyDriver"])
    assert.equal(nameProblem(n), "offensive", n);
});

test("names that impersonate staff are blocked", () => {
  for (const n of ["admin", "Admin_Joe", "AllPlates_Official", "m0derator"]) assert.ok(nameProblem(n), n);
});
