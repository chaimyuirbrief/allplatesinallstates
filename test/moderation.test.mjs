// The road-name filter behind the Community Guidelines.
import { test } from "node:test";
import assert from "node:assert/strict";
import { nameProblem, textProblem } from "../src/moderation.js";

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

test("chat filter: everyday messages about plates and places pass", () => {
  const ok = ["Just spotted Hawaii on I-95!!", "Anyone seen Delaware in Massachusetts?", "Driving through Mississippi, Essex and Middlesex",
 "That's a classic. Great analysis", "My grandma's cocktail party in Hancock", "Saw a raccoon near Scunthorpe lol", "We're in crisis mode, need Alaska",
 "Gay Head lighthouse is in MA", "Cumberland Gap was beautiful", "the document is in my bag", "Good morning everyone", "what a crappy day haha no",
 "Pass the snacks", "I need 3 more for Texas", "title fight", "Is Titusville in Florida?", "The Penistone road", "Assateague ponies!",
 "Not much traffic, damn", "Arkansas plates are rare here", "where are you headed", "i love my therapist", "That was conspicuous",
 "Route 66 in 2024", "hello hello", "Stuck at exit 14", "a skyscraper in Chicago", "Sussex county", "Uranus joke incoming", "naked eye can see it"];
  for (const t of ok) assert.equal(textProblem(t), null, t);
});

test("chat filter: sexual content, nudity requests, contact details, links and abuse are refused", () => {
  const bad = [["send nudes", "sexual"], ["s e n d   p i c s", "sexual"], ["you're so sexy", "sexual"], ["n u d e s pls", "sexual"], ["wanna see my d1ck", "sexual"],
 ["add me on snapchat", "contact"], ["my insta is cool_guy", "contact"], ["call me 555 123 4567", "contact"], ["email me bob@gmail.com", "contact"],
 ["check out www.site.com", "link"], ["go to example dot com", "link"], ["https://x.co/abc", "link"], ["you're a f u c k i n g idiot", "offensive"],
 ["fuuuuck this", "offensive"], ["sh1t driver", "offensive"], ["kys", "offensive"], ["what are you wearing", "sexual"], ["how old are you", "sexual"],
 ["asl?", "sexual"], ["hit me up @plates_guy", "contact"], ["ur a b!tch", "offensive"], ["p0rn", "sexual"], ["show me your boobs", "sexual"], ["dm me", "contact"], ["which school do you go to?", "personal"], ["where do you live", "personal"], ["wanna meet up", "personal"], ["don't tell your parents", "personal"]];
  for (const [t, want] of bad) assert.equal(textProblem(t), want, t);
});
