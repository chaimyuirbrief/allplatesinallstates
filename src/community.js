// Community: public profiles, leaderboards, and staff (owner / moderator) tools.
import { computeStats, weekInfo, validTz, tierFor } from "../public/js/stats.js";
import { json, body, session, limit } from "./lib.js";

const ABBRS = new Set("AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split(" "));
const HANDLE_RE = /^[A-Za-z0-9_]{3,20}$/;
const RESERVED = ["admin", "administrator", "superadmin", "assistantadmin", "owner", "moderator", "mod", "staff", "support", "allplates", "allplatesinallstates", "official", "system", "root", "null", "undefined"];
// A short starter list; moderators can clear any handle.
const BLOCKED = ["fuck", "shit", "cunt", "nigg", "fag", "bitch", "whore", "slut", "rape", "nazi", "hitler", "kike", "spic", "chink", "retard", "porn", "dick", "pussy", "cock"];
const BOARD_SIZE = 50;

export function handleError(h) {
  if (!HANDLE_RE.test(h || "")) return "Use 3–20 letters, numbers or underscores.";
  const lc = h.toLowerCase();
  if (RESERVED.includes(lc)) return "That name is reserved.";
  if (BLOCKED.some((w) => lc.replace(/_/g, "").includes(w))) return "Please choose a different name.";
  return null;
}

export async function roleOf(env, email) {
  const r = await env.DB.prepare("SELECT role FROM roles WHERE email = ?").bind(email).first();
  return r?.role || null;
}

// Recompute a user's leaderboard numbers from their saved progress.
export async function refreshProfile(env, userId, doc, tzHint) {
  const prof = await env.DB.prepare("SELECT tz FROM profiles WHERE user_id = ?").bind(userId).first();
  const tz = validTz(tzHint) ? tzHint : prof?.tz || "UTC";
  const s = computeStats(doc, tz);
  await env.DB.prepare(
    `INSERT INTO profiles (user_id, tz, sightings, states_complete, xp, streak, best_streak, streak_until, week_key, week_xp, badges, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(user_id) DO UPDATE SET tz=excluded.tz, sightings=excluded.sightings, states_complete=excluded.states_complete,
       xp=excluded.xp, streak=excluded.streak, best_streak=MAX(best_streak, excluded.best_streak), streak_until=excluded.streak_until,
       week_key=excluded.week_key, week_xp=excluded.week_xp, badges=excluded.badges, updated_at=excluded.updated_at`
  ).bind(userId, tz, s.sightings, s.statesComplete, s.xp, s.streak, s.best, s.streakUntil, s.weekKey, s.weekXp, s.badges.length, Date.now()).run();
  return s;
}

export const ELIGIBLE = "handle IS NOT NULL AND public = 1 AND hidden = 0 AND user_id NOT IN (SELECT id FROM users WHERE suspended_at IS NOT NULL)";

function boardQuery(board, now) {
  const week = weekInfo(now).key;
  if (board === "week") return { where: `${ELIGIBLE} AND week_key = ? AND week_xp > 0`, args: [week], value: "week_xp", order: "week_xp DESC, xp DESC" };
  if (board === "streak") return { where: `${ELIGIBLE} AND streak_until > ? AND streak > 0`, args: [now], value: "streak", order: "streak DESC, xp DESC" };
  return { where: `${ELIGIBLE} AND xp > 0`, args: [], value: "xp", order: "xp DESC, sightings DESC" };
}

async function staffEmails(env) {
  const { results } = await env.DB.prepare("SELECT u.id, r.role FROM roles r JOIN users u ON u.email = r.email WHERE u.verified_at IS NOT NULL").all();
  return new Map(results.map((r) => [r.id, r.role]));
}

// GET /api/community?board=week|all|streak
export async function community(req, env, url) {
  const s = await session(req, env);
  const now = Date.now();
  const board = ["week", "all", "streak"].includes(url.searchParams.get("board")) ? url.searchParams.get("board") : "week";
  const q = boardQuery(board, now);
  const { results } = await env.DB.prepare(
    `SELECT user_id, handle, home, sightings, xp, streak, ${q.value} AS value FROM profiles WHERE ${q.where} ORDER BY ${q.order} LIMIT ${BOARD_SIZE}`
  ).bind(...q.args).all();
  const staff = await staffEmails(env);

  // Standard competition ranking (ties share a rank).
  let rank = 0, lastVal = null;
  const top = results.map((r, i) => {
    if (r.value !== lastVal) { rank = i + 1; lastVal = r.value; }
    return { rank, handle: r.handle, home: r.home, value: r.value, tier: tierFor(r.sightings).id, role: staff.get(r.user_id) || null, me: !!s && r.user_id === s.user_id };
  });

  let me = null;
  if (s) {
    const p = await env.DB.prepare(`SELECT *, ${q.value} AS value, (${q.where}) AS ok FROM profiles WHERE user_id = ?`).bind(...q.args, s.user_id).first();
    if (p) {
      const better = p.ok
        ? (await env.DB.prepare(`SELECT COUNT(*) AS n FROM profiles WHERE ${q.where} AND ${q.value} > ?`).bind(...q.args, p.value).first()).n
        : null;
      me = { rank: p.ok ? better + 1 : null, value: p.value, handle: p.handle, public: !!p.public, hidden: !!p.hidden };
    }
  }
  const players = (await env.DB.prepare(`SELECT COUNT(*) AS n FROM profiles WHERE ${ELIGIBLE}`).first()).n;
  return json({ ok: true, board, weekKey: weekInfo(now).key, weekEnds: weekInfo(now).end, players, top, me });
}

// GET/PUT /api/profile
export async function profile(req, env) {
  const s = await session(req, env);
  if (!s) return json({ ok: false, error: "Sign in first." }, 401);
  if (req.method === "PUT") {
    const b = await body(req);
    const sets = [], args = [];
    if (b.handle !== undefined) {
      const h = String(b.handle).trim();
      const err = handleError(h);
      if (err) return json({ ok: false, error: err }, 400);
      if (!(await limit(env, "handle", String(s.user_id), 10, 86400))) return json({ ok: false, error: "Too many name changes today." }, 429);
      const taken = await env.DB.prepare("SELECT user_id FROM profiles WHERE handle_lc = ? AND user_id != ?").bind(h.toLowerCase(), s.user_id).first();
      if (taken) return json({ ok: false, error: "That name is taken." }, 409);
      sets.push("handle = ?", "handle_lc = ?"); args.push(h, h.toLowerCase());
    }
    if (b.home !== undefined) { sets.push("home = ?"); args.push(ABBRS.has(b.home) ? b.home : null); }
    if (b.public !== undefined) { sets.push("public = ?"); args.push(b.public ? 1 : 0); }
    if (b.tz !== undefined && validTz(b.tz)) { sets.push("tz = ?"); args.push(b.tz); }
    await env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(s.user_id).run();
    if (sets.length) await env.DB.prepare(`UPDATE profiles SET ${sets.join(", ")} WHERE user_id = ?`).bind(...args, s.user_id).run();
  }
  const p = await env.DB.prepare("SELECT handle, home, public, hidden, tz FROM profiles WHERE user_id = ?").bind(s.user_id).first();
  return json({ ok: true, profile: p ? { ...p, public: !!p.public, hidden: !!p.hidden } : null, role: await roleOf(env, s.email) });
}
