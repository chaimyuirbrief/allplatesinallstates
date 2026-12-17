// Voice logging: turn "Jersey spotted", "Texas and Ohio", "Cali in Nevada",
// "no tag", "Texas temp tag", "government plate" or "undo" into actions. parse() is pure (unit-tested); listen() wraps the
// browser's Web Speech API.
import { STATES } from "./states.js";

const NICK = {
  jersey: "NJ", cali: "CA", calif: "CA", mass: "MA", penn: "PA", pennsy: "PA", conn: "CT",
  bama: "AL", mich: "MI", wisco: "WI", minny: "MN", tenn: "TN", jersy: "NJ",
  "road island": "RI", "rhode isle": "RI", "washington state": "WA", "new hamster": "NH",
  "hawaiian": "HI", "hawai'i": "HI", "texan": "TX", "jersey's": "NJ", "texas's": "TX",
};
// Two-letter codes are trusted only when the recognizer wrote them in capitals,
// and never the ones that are also everyday words.
const WORDY = new Set(["IN", "OR", "OK", "ME", "HI", "OH", "ID", "AL", "LA", "MA", "PA", "DE", "CO", "GA", "MI", "MO", "SC"]);
// Bonus reports: a vehicle with no tag at all, a temporary (paper) tag from a state,
// or a U.S. government (federal) plate.
const NO_TAG = /\b(no|missing|without( a| any)?)( license)? (tag|tags|plate|plates)\b/;
const TEMP_TAG = /\b(temp|temporary|paper|dealer)( license)? (tag|tags|plate|plates)\b/;
const GOV = /\b(gov|govt|government|federal)( license)? (tag|tags|plate|plates)\b|\b(u ?s|united states) government\b/;
const UNDO = /\b(undo|scratch that|cancel( that)?|oops|delete (that|the last( one)?)|take (that|it) back)\b/;

const ALIASES = new Map();
for (const s of STATES) ALIASES.set(s.n.toLowerCase(), s.a);
for (const [k, v] of Object.entries(NICK)) ALIASES.set(k, v);
const MAXLEN = Math.max(...[...ALIASES.keys()].map((k) => k.split(" ").length));
const CODES = new Set(STATES.map((s) => s.a));

const norm = (t) => t.toLowerCase().replace(/[.,!?;:"“”()]/g, " ").replace(/[’]/g, "'").replace(/\s+/g, " ").trim();

/**
 * @returns {{ plates: string[], where: string|null, undo: boolean,
 *             bonus: { k: "none" | "temp" | "gov", p?: string | null }[] }}
 * With "temp tag" in the phrase, the states named become temporary tags (bonus)
 * instead of plates; with none named, p is null and the app asks which state.
 */
export function parse(text) {
  const raw = String(text || "");
  const out = { plates: [], where: null, undo: false, bonus: [] };
  if (UNDO.test(norm(raw))) { out.undo = true; return out; }
  const rawTokens = raw.replace(/[.,!?;:"“”()]/g, " ").split(/\s+/).filter(Boolean);
  const tokens = norm(raw).split(" ").filter(Boolean);
  // Join spelled-out codes: "N J" → "NJ" (only uppercase single letters, as recognizers write them).
  for (let i = 0; i < tokens.length; i++) {
    let ab = null, used = 0;
    for (let n = Math.min(MAXLEN, tokens.length - i); n >= 1 && !ab; n--) {
      const phrase = tokens.slice(i, i + n).join(" ");
      if (ALIASES.has(phrase)) { ab = ALIASES.get(phrase); used = n; }
    }
    if (!ab) {
      const r = rawTokens[i] || "";
      if (/^[A-Z]{2}$/.test(r) && CODES.has(r) && !WORDY.has(r)) { ab = r; used = 1; }
      else if (/^[A-Z]$/.test(r) && /^[A-Z]$/.test(rawTokens[i + 1] || "") && CODES.has(r + rawTokens[i + 1]) && tokens.length === rawTokens.length) { ab = r + rawTokens[i + 1]; used = 2; }
    }
    if (!ab) continue;
    const prev = tokens[i - 1];
    if ((prev === "in" || prev === "through" || prev === "at") && !out.where) out.where = ab;
    else if (!out.plates.includes(ab)) out.plates.push(ab);
    i += used - 1;
  }
  const said = norm(raw);
  if (TEMP_TAG.test(said)) {
    out.bonus = out.plates.length ? out.plates.map((p) => ({ k: "temp", p })) : [{ k: "temp", p: null }];
    out.plates = [];
  }
  if (NO_TAG.test(said)) out.bonus.push({ k: "none" });
  if (GOV.test(said)) out.bonus.push({ k: "gov" });
  return out;
}

export const voiceSupported = () => typeof window !== "undefined" && !!(window.SpeechRecognition || window.webkitSpeechRecognition);

// Keeps listening (restarting after pauses) until stop() is called or it's idle for `idleMs`.
// onText(alternatives) receives each final result's transcripts, best first.
export function listen({ onText, onState, onError, idleMs = 120000 }) {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  const rec = new SR();
  rec.lang = "en-US";
  rec.continuous = true;
  rec.interimResults = false;
  rec.maxAlternatives = 4;
  let on = true, idle;
  const bump = () => { clearTimeout(idle); idle = setTimeout(stop, idleMs); };
  rec.onresult = (e) => {
    bump();
    for (let i = e.resultIndex; i < e.results.length; i++) {
      if (!e.results[i].isFinal) continue;
      onText([...e.results[i]].map((a) => a.transcript));
    }
  };
  rec.onerror = (e) => {
    if (e.error === "no-speech" || e.error === "aborted") return;
    on = false; onError?.(e.error);
  };
  rec.onend = () => {
    if (on) { try { rec.start(); } catch { on = false; onState?.(false); } }
    else onState?.(false);
  };
  function stop() { on = false; clearTimeout(idle); try { rec.stop(); } catch {} }
  try { rec.start(); onState?.(true); bump(); } catch (e) { onError?.(e.name || "start"); }
  return { stop };
}

const synth = () => (typeof window !== "undefined" ? window.speechSynthesis : null);
export function say(text, onDone) {
  const s = synth(); if (!s) { onDone?.(); return; }
  try {
    s.cancel();
    const u = new SpeechSynthesisUtterance(text);
    u.rate = 1.05; u.lang = "en-US";
    u.onend = u.onerror = () => onDone?.();
    s.speak(u);
  } catch { onDone?.(); /* speaking back is a nicety; never let it break logging */ }
}
