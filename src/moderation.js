// Community guidelines, enforced (Google Play user-generated content policy and App Store
// guideline 1.2): a filter on road names, reports about players, blocking, an automatic hold
// after reports from several players, staff notification, and a contact form.
//
// Players publish their road name (and optional home state) on the leaderboards, and
// text messages in Road chat (src/chat.js). Both are filtered, reportable and moderated.
import { json, body, session, limit, tooMany, ip, hmac, sendMail, escHtml } from "./lib.js";

/* ---------------- road-name filter ---------------- */

// Look-alike characters people use to slip words past a filter.
const LEET = { 0: "o", 1: "i", "!": "i", "|": "i", 3: "e", 4: "a", "@": "a", 5: "s", $: "s", 7: "t", "+": "t", 8: "b", 9: "g", 6: "g", 2: "z" };
// Blocked anywhere inside a word (after removing underscores and look-alikes).
// Sexual terms and nudity: in chat these also count toward an automatic mute.
const SEXUAL_ANYWHERE = [
  "cunt", "whore", "slut", "twat", "wank", "dick", "cock", "pussy", "penis", "vagina", "boob", "titty", "titties", "porn",
  "nude", "naked", "nudity", "horny", "dildo", "blowjob", "handjob", "rimjob", "orgasm", "milf", "hentai", "xxx", "jizz", "semen",
  "cum4", "cumm", "fellat", "anus", "bukkake", "fetish", "pedo", "paedo", "molest", "incest", "bestial", "onlyfans", "nsfw",
  "sexting", "nudes", "erotic", "stripper", "masturbat", "genital", "lingerie", "thong", "underwear",
];
const ABUSE_ANYWHERE = [
  // profanity
  "fuck", "fuk", "fck", "phuck", "shit", "sh1t", "bitch", "biatch", "bollock", "asshole", "bastard", "motherf", "douche",
  // slurs and hate
  "nigg", "nigr", "n1gg", "fag", "dyke", "tranny", "retard", "spic", "chink", "gook", "kike", "wetback", "beaner",
  "raghead", "towelhead", "sandnig", "coon", "jigaboo", "porchmonk", "zipperhead", "gypsy", "kyke", "heeb", "shylock",
  "nazi", "hitler", "heil", "swastika", "kkk", "whitepower", "whitepride", "1488", "isis", "jihad", "holocaust",
  // violence and drugs
  "rape", "rapist", "killall", "murder", "suicide", "kys", "killyourself", "shooter", "terroris", "cocaine", "heroin", "meth",
];
const BLOCKED_ANYWHERE = [...SEXUAL_ANYWHERE, ...ABUSE_ANYWHERE];
// Blocked only as a whole word (they appear inside innocent words).
const SEXUAL_WORDS = ["anal", "tit", "tits", "sex", "sexy", "cum", "fap", "thot", "spunk", "nip", "nips", "nipple", "nipples", "butt", "booty", "breasts", "asl", "dtf", "bra", "panties"];
const ABUSE_WORDS = ["ass", "arse", "hoe", "hoes", "pis", "piss", "crap", "damn", "nig", "jap", "paki", "homo", "gay"];
const BLOCKED_WORDS = [...SEXUAL_WORDS.slice(0, 9), ...ABUSE_WORDS];
// Fine in a sentence, though not in a road name: talking about places, history or news.
const CHAT_OK = new Set(["gay", "crap", "damn", "murder", "suicide", "shooter", "holocaust", "isis", "jihad", "butt", "bra", "underwear", "thong", "lingerie", "naked"]);
// Words that contain a blocked fragment but are fine.
const ALLOWED = [
  "peacock", "hancock", "cockatoo", "cockatiel", "cockpit", "cockroach", "woodcock", "shuttlecock", "babcock", "hitchcock", "cocktail",
  "dickens", "dickson", "dickinson", "dickey", "benedick", "scunthorpe", "therapist", "grape", "drape", "scrape", "trapeze", "rapeseed",
  "assassin", "bassist", "classic", "passion", "embassy", "massachusetts", "analyst", "canal", "banal", "titan", "titanic", "petite",
  "shitake", "shiitake", "cumberland", "cucumber", "document", "circumstance", "spice", "spicy", "hello", "shell", "michigan",
  "pistol", "piston", "pisa", "mississippi", "spica", "fagan", "faggot_", "coonhound", "raccoon", "tycoon", "cocoon", "scoop",
  "methodist", "method", "metha", "something", "cockburn", "pussycat", "heroine", "heroes", "nazir", "arsenal", "glasses",
  "kissimmee", "hello_kitty", "thermos", "methuen", "isisford", "wankel", "suicide_squad", "boobook", "assateague", "sussex", "essex", "middlesex",
  "crisis", "conspicu", "auspic", "despicab", "manuscript", "janus", "uranus", "tetanus", "parapet", "swank", "retardant", "scrap",
  "manus", "shitty_", "cocky_", "hitchhik", "penistone", "dickinson", "spicer", "dickerson", "cockrell", "thongs_", "anusha",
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
// Allowed words, also with repeated letters squeezed (the filter checks squeezed forms too).
const ALLOWED_FORMS = [...new Set(ALLOWED.flatMap((w) => { const x = w.replace(/_/g, ""); return [x, x.replace(/(.)\1+/g, "$1")]; }))].sort((x, y) => y.length - x.length);
function stripAllowed(s) {
  let out = s;
  for (const w of ALLOWED_FORMS) out = out.split(w).join("");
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

/* ---------------- chat-message filter ---------------- */

// Words people use to move a conversation somewhere unmoderated (a grooming and scam risk).
const OFF_PLATFORM = ["snapchat", "snap", "insta", "instagram", "ig", "tiktok", "discord", "telegram", "whatsapp", "kik", "wickr",
  "signal", "skype", "facetime", "dm", "dms", "pm", "venmo", "cashapp", "paypal", "zelle", "giftcard", "robux", "telegramme"];
const SEXUAL_PHRASES = ["sendpic", "sendpics", "sendnude", "sendme", "picofyou", "picsofyou", "showme", "showyour", "takeoff", "whatareyouwearing", "areyoualone", "howoldareyou", "agesexlocation", "sendaphoto", "sendphoto"];
// Asking where someone lives, goes to school or how to find them (personal information).
const PERSONAL_PHRASES = ["whatschool", "whichschool", "whereschool", "schooldoyougo", "schoolyougo", "whatgrade", "wheredoyoulive", "whereyoulive",
  "wheredoyoustay", "youraddress", "myaddress", "yourphone", "yournumber", "mynumberis", "textme", "callme", "meetme", "meetup", "comeover",
  "yourrealname", "whatsyourname", "whereareyounow", "whereareyourparents", "parentshome", "dontellyour", "donttellyour", "ourlittlesecret", "keepasecret"];
const LINK = /(https?:\/\/|www\.|\b[a-z0-9-]{2,}\s*(\.|\(dot\)|\[dot\]|\sdot\s)\s*(com|net|org|io|gg|me|co|ly|xyz|tv|app|link|info|biz|us|uk|ca|ru|cc|to|site|online|shop|live|chat|club|fun|vip|top)\b)/i;
const EMAIL = /[^\s@]+\s*(@|\(at\)|\[at\])\s*[^\s@]+\.[a-z]{2,}/i;
const PHONE = /(\d[\s().-]*){7,}/;
const HANDLE_AT = /(^|\s)@[a-z0-9_.]{3,}/i;

function wordHits(word) {
  const fs = forms(word).map(stripAllowed);
  if (fs.some((f) => SEXUAL_ANYWHERE.some((w) => f.includes(w)))) return "sexual";
  if (fs.some((f) => ABUSE_ANYWHERE.some((w) => f.includes(w.replace(/[^a-z0-9]/g, ""))))) return "offensive";
  const plain = word.toLowerCase().replace(/[^a-z]/g, "");
  const squeezed = plain.replace(/(.)\1+/g, "$1");
  if ([plain, squeezed, ...fs].some((w) => SEXUAL_WORDS.includes(w))) return "sexual";
  if ([plain, squeezed, ...fs].some((w) => ABUSE_WORDS.includes(w))) return "offensive";
  return null;
}

/**
 * Why a chat message isn't allowed, or null:
 *   "link"    a web address,
 *   "contact" an email, phone number, @handle or a push to another app,
 *   "personal" asking where someone lives or goes to school, to meet up, or to keep secrets,
 *   "sexual"  sexual content, nudity, or requests for pictures (counts toward an automatic mute),
 *   "offensive" profanity, slurs, hate, violence or drugs.
 */
export function textProblem(text) {
  const t = String(text);
  if (EMAIL.test(t) || PHONE.test(t) || HANDLE_AT.test(t)) return "contact";
  if (LINK.test(t)) return "link";
  const words = t.split(/\s+/).filter(Boolean);
  // Letters spaced out to dodge the filter ("f u c k", "n.u.d.e.s").
  const joined = [];
  let run = "";
  for (const w of words) {
    if (w.replace(/[^a-z0-9@$!|+]/gi, "").length === 1) run += w;
    else { if (run.length >= 3) joined.push(run); run = ""; }
  }
  if (run.length >= 3) joined.push(run);
  const flat = t.toLowerCase().replace(/[^a-z]/g, "");
  if (SEXUAL_PHRASES.some((p) => flat.includes(p))) return "sexual";
  if (PERSONAL_PHRASES.some((p) => flat.includes(p))) return "personal";
  const lower = words.map((w) => w.toLowerCase().replace(/[^a-z]/g, ""));
  if (lower.some((w) => OFF_PLATFORM.includes(w))) return "contact";
  let worst = null;
  for (const w of [...words, ...joined]) {
    const plain = w.toLowerCase().replace(/[^a-z]/g, "");
    if (CHAT_OK.has(plain)) continue;
    const hit = wordHits(w);
    if (hit === "sexual") return "sexual";
    if (hit) worst = hit;
  }
  return worst;
}

/* ---------------- reports, blocks, contact ---------------- */

export const REPORT_REASONS = {
  offensive_name: "Offensive or inappropriate road name",
  harassment: "Harassment or hate",
  impersonation: "Pretending to be staff or someone else",
  cheating: "Cheating (impossible scores)",
  sexual: "Nudity or sexual content",
  child_safety: "A child may be at risk",
  personal_info: "Sharing or asking for personal information",
  spam: "Spam or scams",
  other: "Something else",
};
// Taken down as soon as one signed-in player reports them, before staff review.
export const URGENT_REASONS = new Set(["sexual", "child_safety"]);
const MESSAGE_HIDE_AT = 2; // distinct signed-in reporters before any other reported message is taken down
const CONTACT_TOPICS = { question: "A question", report: "Report a problem or a player", child_safety: "A child safety concern", privacy: "Privacy or my data", delete: "Delete my account", other: "Something else" };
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
      if (b.messageId != null) return reportMessage(env, s, Number(b.messageId) || 0, reason, details);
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
      await mailStaff(env, `${topic === "child_safety" ? "URGENT " : ""}Contact: ${CONTACT_TOPICS[topic]}`, `From: ${email}${s ? ` (signed in as ${s.email})` : " (not signed in)"}\nTopic: ${CONTACT_TOPICS[topic]}\n\n${message}\n\nReply to ${email} directly.`);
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
        // Blocking also ends any private chat between the two (and its messages).
        const [a, z] = s.user_id < t.user_id ? [s.user_id, t.user_id] : [t.user_id, s.user_id];
        await env.DB.batch([
          env.DB.prepare("INSERT OR IGNORE INTO blocks (user_id, blocked_id, created_at) VALUES (?,?,?)").bind(s.user_id, t.user_id, Date.now()),
          env.DB.prepare("DELETE FROM chat_messages WHERE dm_id IN (SELECT id FROM dms WHERE a_id = ? AND b_id = ? AND closed_at IS NULL)").bind(a, z),
          env.DB.prepare("UPDATE dms SET closed_at = ? WHERE a_id = ? AND b_id = ? AND closed_at IS NULL").bind(Date.now(), a, z),
        ]);
      }
    }
    const { results } = await env.DB.prepare("SELECT b.blocked_id AS id, p.handle FROM blocks b LEFT JOIN profiles p ON p.user_id = b.blocked_id WHERE b.user_id = ? ORDER BY b.created_at DESC").bind(s.user_id).all();
    return json({ ok: true, blocked: results.map((r) => ({ id: r.id, handle: r.handle || null })) });
  }
  return null;
}

/** A report about one chat message: copy it as evidence, take it down when needed, tell staff. */
async function reportMessage(env, s, messageId, reason, details) {
  if (!s) return json({ ok: false, error: "Sign in first." }, 401);
  const m = await env.DB.prepare(
    `SELECT m.id, m.user_id, m.body, m.hidden_at, m.room, m.dm_id, p.handle, r.role FROM chat_messages m JOIN users u ON u.id = m.user_id
     LEFT JOIN profiles p ON p.user_id = m.user_id LEFT JOIN roles r ON r.email = u.email WHERE m.id = ?1
       AND (EXISTS (SELECT 1 FROM chat_members c WHERE c.user_id = ?2 AND c.room = m.room)
         OR EXISTS (SELECT 1 FROM dms d WHERE d.id = m.dm_id AND ?2 IN (d.a_id, d.b_id)))`
  ).bind(messageId, s.user_id).first();
  if (!m) return json({ ok: false, error: "That message is gone already." }, 404);
  if (m.user_id === s.user_id) return json({ ok: false, error: "That's your own message." }, 400);
  if (!(await limit(env, "report", `u:${s.user_id}`, 20, 86400))) return tooMany();
  const key = await hmac(env, `reporter:u:${s.user_id}`);
  const now = Date.now();
  await env.DB.prepare("INSERT OR IGNORE INTO reports (target_id, reporter_id, reporter_key, handle, reason, details, created_at, message_id, message_body) VALUES (?,?,?,?,?,?,?,?,?)")
    .bind(m.user_id, s.user_id, key, m.handle, reason, details || null, now, m.id, m.body).run();

  const urgent = URGENT_REASONS.has(reason);
  const n = (await env.DB.prepare("SELECT count(DISTINCT reporter_key) AS n FROM reports WHERE message_id = ? AND resolved_at IS NULL").bind(m.id).first()).n;
  let action = null;
  if (!m.hidden_at && (urgent || n >= MESSAGE_HIDE_AT)) {
    const why = urgent ? reason : "reports";
    const steps = [env.DB.prepare("UPDATE chat_messages SET hidden_at = ?, hidden_why = ? WHERE id = ? AND hidden_at IS NULL").bind(now, why, m.id)];
    action = "message taken down until reviewed";
    // A possible risk to a child: stop the sender chatting until staff look.
    if (reason === "child_safety" && !m.role) {
      steps.push(env.DB.prepare("UPDATE profiles SET chat_muted_at = coalesce(chat_muted_at, ?) WHERE user_id = ?").bind(now, m.user_id));
      action += "; sender muted in chat";
    }
    steps.push(env.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?)")
      .bind(now, null, "automatic", "hide_chat_message", "account", String(m.user_id), `message ${m.id} reported (${REPORT_REASONS[reason]}): ${action}`, null));
    await env.DB.batch(steps);
  }
  if (urgent || action || (await limit(env, "report-mail", String(m.user_id), 1, 6 * 3600))) {
    await mailStaff(env, `${urgent ? "URGENT " : ""}Chat report: ${m.handle || "a player"}${action ? ` (${action})` : ""}`,
      `A Road chat message from "${m.handle || "?"}" was reported: ${REPORT_REASONS[reason]}.\n\nMessage: "${m.body}"\n${details ? `\nDetails: ${details}\n` : ""}\nReports on this message: ${n}.${action ? ` Done automatically: ${action}.` : ""}\n\nReview: ${consoleLink(env, m.user_id)}\n\n${reason === "child_safety" ? "This may involve a child's safety. Review now. If it involves child sexual abuse or exploitation, report it to NCMEC (report.cybertip.org) and keep the evidence; don't forward the content." : "Please act within 24 hours (the Community Guidelines promise this)."}`);
  }
  return json({ ok: true, hidden: !!action || !!m.hidden_at });
}

/**
 * Close a player's open reports after staff act on them, and lift an automatic hold.
 * "no_action" also puts back chat messages that reports took down; "messages_removed" deletes them.
 */
export async function resolveReports(env, targetId, staffId, outcome) {
  const now = Date.now();
  const reported = "SELECT message_id FROM reports WHERE target_id = ?1 AND resolved_at IS NULL AND message_id IS NOT NULL";
  const steps = [];
  if (outcome === "no_action") steps.push(env.DB.prepare(`UPDATE chat_messages SET hidden_at = NULL, hidden_why = NULL WHERE user_id = ?1 AND hidden_why != 'staff' AND id IN (${reported})`).bind(targetId));
  if (outcome === "messages_removed") steps.push(env.DB.prepare(`DELETE FROM chat_messages WHERE user_id = ?1 AND id IN (${reported})`).bind(targetId));
  steps.push(
    env.DB.prepare("UPDATE reports SET resolved_at = ?, resolved_by = ?, outcome = ? WHERE target_id = ? AND resolved_at IS NULL").bind(now, staffId, outcome, targetId),
    env.DB.prepare("UPDATE profiles SET held_at = NULL WHERE user_id = ?").bind(targetId),
  );
  await env.DB.batch(steps);
}

export { mailStaff, consoleLink };
