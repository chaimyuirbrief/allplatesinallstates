import test from "node:test";
import assert from "node:assert/strict";
import { parse } from "../public/js/voice.js";

test("plate phrases", () => {
  assert.deepEqual(parse("Jersey spotted"), { plates: ["NJ"], where: null, undo: false });
  assert.deepEqual(parse("new jersey").plates, ["NJ"]);
  assert.deepEqual(parse("Spotted Texas and Ohio!").plates, ["TX", "OH"]);
  assert.deepEqual(parse("West Virginia").plates, ["WV"]);
  assert.deepEqual(parse("Virginia").plates, ["VA"]);
  assert.deepEqual(parse("Arkansas plate").plates, ["AR"]);
  assert.deepEqual(parse("Kansas").plates, ["KS"]);
  assert.deepEqual(parse("Cali spotted").plates, ["CA"]);
  assert.deepEqual(parse("saw a Mass plate").plates, ["MA"]);
  assert.deepEqual(parse("road island").plates, ["RI"]);
  assert.deepEqual(parse("North Carolina, South Dakota").plates, ["NC", "SD"]);
  assert.deepEqual(parse("NJ spotted").plates, ["NJ"]);
  assert.deepEqual(parse("N J").plates, ["NJ"]);
});

test("everyday words aren't states", () => {
  assert.deepEqual(parse("OK I'm in the car").plates, []);
  assert.deepEqual(parse("oh hi me").plates, []);
  assert.deepEqual(parse("Carolina").plates, []); // ambiguous
  assert.deepEqual(parse("Indianapolis").plates, []);
});

test("location with 'in'", () => {
  assert.deepEqual(parse("Jersey spotted in Tennessee"), { plates: ["NJ"], where: "TN", undo: false });
  assert.deepEqual(parse("I'm in Ohio"), { plates: [], where: "OH", undo: false });
  assert.deepEqual(parse("Indiana in Indiana"), { plates: ["IN"], where: "IN", undo: false });
});

test("undo", () => {
  assert.equal(parse("undo").undo, true);
  assert.equal(parse("scratch that").undo, true);
  assert.equal(parse("oops").undo, true);
  assert.equal(parse("Ohio").undo, false);
});
