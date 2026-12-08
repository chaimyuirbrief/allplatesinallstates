// Community guidelines, enforced (Google Play user-generated content policy and App Store
// guideline 1.2): a filter on road names, reports about players, blocking, an automatic hold
// after reports from several players, staff notification, and a contact form.
//
// The only thing players publish is their road name (and optional home state) on the
// leaderboards, so that is what is filtered, reported and moderated.
import { json, body, session, limit, tooMany, ip, hmac, sendMail, escHtml } from "./lib.js";

/* ---------------- road-name filter ---------------- */

// Look-alike characters people use to slip words past a filter.
const LEET = { 0: "o", 1: "i", "!": "i", "|": "i", 3: "e", 4: "a", "@": "a", 5: "s", $: "s", 7: "t", "+": "t", 8: "b", 9: "g", 6: "g", 2: "z" };
// Blocked anywhere inside a name (after removing underscores and look-alikes).
const BLOCKED_ANYWHERE = [
  // profanity and sexual terms
  "fuck", "fuk", "fck", "phuck", "shit", "sh1t", "cunt", "bitch", "biatch", "whore", "slut", "twat", "wank", "bollock",
  "dick", "cock", "pussy", "penis", "vagina", "boob", "titty", "titties", "porn", "nude", "naked", "horny", "dildo",
  "blowjob", "handjob", "rimjob", "orgasm", "milf", "hentai", "xxx", "jizz", "semen", "cum4", "cumm", "fellat", "anus", "asshole",
  "bastard", "motherf", "douche", "bukkake", "fetish", "pedo", "paedo", "molest", "incest", "bestial",
  // slurs and hate
  "nigg", "nigr", "n1gg", "fag", "dyke", "tranny", "retard", "spic", "chink", "gook", "kike", "wetback", "beaner",
  "raghead", "towelhead", "sandnig", "coon", "jigaboo", "porchmonk", "zipperhead", "gypsy", "kyke", "heeb", "shylock",
  "nazi", "hitler", "heil", "swastika", "kkk", "whitepower", "whitepride", "1488", "isis", "jihad", "holocaust",
  // violence and drugs
  "rape", "rapist", "killall", "murder", "suicide", "kys", "killyourself", "shooter", "terroris", "cocaine", "heroin", "meth",
];
// Blocked only as a whole word (they appear inside innocent words).
const BLOCKED_WORDS = ["ass", "arse", "anal", "tit", "tits", "sex", "sexy", "cum", "fap", "hoe", "hoes", "thot", "spunk", "pis", "piss", "crap", "damn", "nig", "jap", "paki", "homo", "gay"];
// Words that contain a blocked fragment but are fine.
const ALLOWED = [
  "peacock", "hancock", "cockatoo", "cockatiel", "cockpit", "cockroach", "woodcock", "shuttlecock", "babcock", "hitchcock", "cocktail",
  "dickens", "dickson", "dickinson", "dickey", "benedick", "scunthorpe", "therapist", "grape", "drape", "scrape", "trapeze", "rapeseed",
  "assassin", "bassist", "classic", "passion", "embassy", "massachusetts", "analyst", "canal", "banal", "titan", "titanic", "petite",
  "shitake", "shiitake", "cumberland", "cucumber", "document", "circumstance", "spice", "spicy", "hello", "shell", "michigan",
  "pistol", "piston", "pisa", "mississippi", "spica", "fagan", "faggot_", "coonhound", "raccoon", "tycoon", "cocoon", "scoop",
  "methodist", "method", "metha", "something", "cockburn", "pussycat", "heroine", "heroes", "nazir", "arsenal", "glasses",
  "kissimmee", "hello_kitty", "thermos", "methuen", "isisford", "wankel", "suicide_squad", "boobook", "assateague", "sussex", "essex", "middlesex",
];
// Names that look official or impersonate staff.
const RESERVED = ["admin", "administrator", "superadmin", "assistantadmin", "owner", "moderator", "mod", "staff", "support", "allplates",
  "allplatesinallstates", "official", "system", "root", "null", "undefined", "anonymous", "deleted", "google", "apple", "android"];
const IMPERSONATION = ["admin", "moderator", "official", "allplates", "staffmember", "supportteam"];

function forms(name) {
  const lc = String(name).toLowerCase();
  const plain = lc.replace(/[_\s.-]+/g, "");
  const leet = [...plain].map((c) => LEET[c] ?? c).join("").replace(/[^a-z]/g, "");
  const leetL = [...plain].map((c) => (c === "1" || c === "|" ? "l" : LEET[c] ?? c)).join("").replace(/[^a-z]/g, "");
  const squeeze = (s) => s.replace(/(.)\1+/g, "$1");
  return [...new Set([plain, leet, leetL, squeeze(leet), squeeze(leetL)])];
}
function stripAllowed(s) {
  let out = s;
  for (const w of ALLOWED) out = out.split(w.replace(/_/g, "")).join("");
  return out;
}

/** Why a road name isn't allowed, or null. Players see a neutral message; staff see the reason. */
export function nameProblem(name) {
  const lc = String(name).toLowerCase();
  if (RESERVED.includes(lc.replace(/_/g, ""))) return "reserved";
  const fs = forms(name);
  if (fs.some((f) => IMPERSONATION.some((w) => f.includes(w)))) return "impersonation";
  if (fs.some((f) => { const s = stripAllowed(f); return BLOCKED_ANYWHERE.some((w) => s.includes(w.replace(/[^a-z0-9]/g, ""))); })) return "offensive";
  // Whole words: split the original on underscores, digits and case changes.
  const words = String(name).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
  if (words.some((w) => BLOCKED_WORDS.includes(w) || BLOCKED_WORDS.includes(w.replace(/(.)\1+/g, "$1")))) return "offensive";
  return null;
}

/* ---------------- reports, blocks, contact ---------------- */

export const REPORT_REASONS = {
  offensive_name: "Offensive or inappropriate road name",
  harassment: "Harassment or hate",
  impersonation: "Pretending to be staff or someone else",
  cheating: "Cheating (impossible scores)",
  other: "Something else",
};
const CONTACT_TOPICS = { question: "A question", report: "Report a problem or a player", privacy: "Privacy or my data", delete: "Delete my account", other: "Something else" };
const HOLD_AT = 3; // distinct signed-in reporters before a player is taken off leaderboards pending review

async function staffEmails(env) {
  const { results } = await env.DB.prepare("SELECT email FROM roles WHERE role IN ('owner', 'superadmin', 'admin')").all();
  return results.map((r) => r.email);
}
async function mailStaff(env, subject, text) {
  for (const to of await staffEmails(env)) await sendMail(env, { to, subject, text, html: `<pre style="font:14px/1.5 system-ui,sans-serif;white-space:pre-wrap">${escHtml(text)}</pre>` });
}
const consoleLink = (env, id) => `https://${env.ADMIN_HOST || "admin." + env.CANONICAL_HOST}/#people/${id}`;

async function targetByHandle(env, handle) {
  const h = String(handle || "").trim().toLowerCase();
  if (!h || h.length > 20) return null;
  return env.DB.prepare("SELECT p.user_id, p.handle, p.held_at, r.role FROM profiles p JOIN users u ON u.id = p.user_id LEFT JOIN roles r ON r.email = u.email WHERE p.handle_lc = ?").bind(h).first();
}

export async function handleModeration(req, env, url) {
  const route = `${req.method} ${url.pathname}`;
  switch (route) {
    case "POST /api/report": {
      const b = await body(req);
      const s = await session(req, env);
      const reason = String(b.reason || "");
      if (!REPORT_REASONS[reason]) return json({ ok: false, error: "Choose a reason." }, 400);
      const details = String(b.details || "").trim().slice(0, 500);
      const t = await targetByHandle(env, b.handle);
      if (!t) return json({ ok: false, error: "That player isn't on the leaderboards any more." }, 404);
      if (s && t.user_id === s.user_id) return json({ ok: false, error: "That's you." }, 400);
      const who = s ? `u:${s.user_id}` : `ip:${ip(req)}`;
      if (!(await limit(env, "report", who, 20, 86400))) return tooMany();
      const key = await hmac(env, `reporter:${who}`);
      const now = Date.now();
      await env.DB.prepare("INSERT OR IGNORE INTO reports (target_id, reporter_id, reporter_key, handle, reason, details, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(t.user_id, s?.user_id ?? null, key, t.handle, reason, details || null, now).run();

      // Several different signed-in players reporting: off the boards until staff look.
      const n = (await env.DB.prepare("SELECT count(DISTINCT reporter_key) AS n FROM reports WHERE target_id = ? AND resolved_at IS NULL AND reporter_id IS NOT NULL").bind(t.user_id).first()).n;
      let held = false;
      if (n >= HOLD_AT && !t.held_at && !t.role) {
        await env.DB.batch([
          env.DB.prepare("UPDATE profiles SET held_at = ? WHERE user_id = ?").bind(now, t.user_id),
          env.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?)")
            .bind(now, null, "automatic", "hold_after_reports", "account", String(t.user_id), `${n} players reported "${t.handle}"; off leaderboards until reviewed`, null),
        ]);
        held = true;
      }
      if (held || (await limit(env, "report-mail", String(t.user_id), 1, 6 * 3600))) {
        await mailStaff(env, `Player report: ${t.handle}${held ? " (taken off leaderboards)" : ""}`,
          `"${t.handle}" was reported: ${REPORT_REASONS[reason]}.\n${details ? `\nDetails: ${details}\n` : ""}\nOpen reports from ${n} signed-in player${n === 1 ? "" : "s"}.${held ? " They are off the leaderboards until someone reviews the reports." : ""}\n\nReview: ${consoleLink(env, t.user_id)}\n\nPlease act within 24 hours (the Community Guidelines promise this).`);
      }
      return json({ ok: true });
    }

    case "POST /api/contact": {
      const b = await body(req);
      if (b.website) return json({ ok: true }); // honeypot
      const email = String(b.email || "").trim().toLowerCase();
      const topic = CONTACT_TOPICS[b.topic] ? b.topic : "other";
      const message = String(b.message || "").trim().slice(0, 4000);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ ok: false, error: "Enter your email so we can reply." }, 400);
      if (message.length < 5) return json({ ok: false, error: "Write a message." }, 400);
      if (!(await limit(env, "contact-ip", ip(req), 5, 86400))) return tooMany();
      const s = await session(req, env);
      await env.DB.prepare("INSERT INTO contact_messages (user_id, email, topic, message, created_at) VALUES (?,?,?,?,?)").bind(s?.user_id ?? null, email, topic, message, Date.now()).run();
      await mailStaff(env, `Contact: ${CONTACT_TOPICS[topic]}`, `From: ${email}${s ? ` (signed in as ${s.email})` : " (not signed in)"}\nTopic: ${CONTACT_TOPICS[topic]}\n\n${message}\n\nReply to ${email} directly.`);
      return json({ ok: true });
    }
  }

  if (route === "GET /api/blocks" || route === "POST /api/block") {
    const s = await session(req, env);
    if (!s) return json({ ok: false, error: "Sign in first." }, 401);
    if (req.method === "POST") {
      const b = await body(req);
      if (b.unblock != null) {
        await env.DB.prepare("DELETE FROM blocks WHERE user_id = ? AND blocked_id = ?").bind(s.user_id, Number(b.unblock) || 0).run();
      } else {
        const t = await targetByHandle(env, b.handle);
        if (!t) return json({ ok: false, error: "That player isn't on the leaderboards any more." }, 404);
        if (t.user_id === s.user_id) return json({ ok: false, error: "That's you." }, 400);
        await env.DB.prepare("INSERT OR IGNORE INTO blocks (user_id, blocked_id, created_at) VALUES (?,?,?)").bind(s.user_id, t.user_id, Date.now()).run();
      }
    }
    const { results } = await env.DB.prepare("SELECT b.blocked_id AS id, p.handle FROM blocks b LEFT JOIN profiles p ON p.user_id = b.blocked_id WHERE b.user_id = ? ORDER BY b.created_at DESC").bind(s.user_id).all();
    return json({ ok: true, blocked: results.map((r) => ({ id: r.id, handle: r.handle || null })) });
  }
  return null;
}

/** Close a player's open reports after staff act on them (and lift an automatic hold). */
export async function resolveReports(env, targetId, staffId, outcome) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("UPDATE reports SET resolved_at = ?, resolved_by = ?, outcome = ? WHERE target_id = ? AND resolved_at IS NULL").bind(now, staffId, outcome, targetId),
    env.DB.prepare("UPDATE profiles SET held_at = NULL WHERE user_id = ?").bind(targetId),
  ]);
}
