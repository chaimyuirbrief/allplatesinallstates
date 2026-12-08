import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stateAt } from "../public/js/geo.js";

const g = JSON.parse(readFileSync(new URL("../public/data/states.geo.json", import.meta.url)));

test("boundary file has all 50 states", () => assert.equal(Object.keys(g.states).length, 50));

test("finds the state for well-known places", () => {
  const cases = [
    ["Nashville", 36.162, -86.781, "TN"], ["Newark", 40.735, -74.172, "NJ"], ["Manhattan", 40.783, -73.971, "NY"],
    ["Kansas City MO", 39.0997, -94.5786, "MO"], ["Kansas City KS", 39.114, -94.627, "KS"],
    ["Texarkana TX", 33.425, -94.06, "TX"], ["Texarkana AR", 33.441, -94.0, "AR"],
    ["Honolulu", 21.307, -157.858, "HI"], ["Anchorage", 61.218, -149.9, "AK"], ["Adak (Aleutians)", 51.88, -176.66, "AK"],
    ["Key West", 24.555, -81.78, "FL"], ["Chicago", 41.878, -87.63, "IL"], ["Seattle", 47.606, -122.332, "WA"],
    ["Portland OR", 45.515, -122.679, "OR"], ["Vancouver WA", 45.639, -122.661, "WA"], ["Four Corners UT side", 37.02, -109.06, "UT"],
    ["Lake Pontchartrain Causeway", 30.2, -90.115, "LA"], ["Bangor", 44.801, -68.778, "ME"], ["Providence", 41.824, -71.413, "RI"],
  ];
  for (const [name, lat, lon, want] of cases) assert.equal(stateAt(lat, lon, g), want, name);
});

test("outside the 50 states → null", () => {
  assert.equal(stateAt(51.507, -0.128, g), null);   // London
  assert.equal(stateAt(43.0, -87.0, g), null);      // middle of Lake Michigan
  assert.equal(stateAt(45.5, -73.57, g), null);     // Montreal
  assert.equal(stateAt(NaN, 0, g), null);
});
