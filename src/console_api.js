// The admin console's JSON API, /api/console/* on the admin host (ADMIN_HOST):
// the Console kit's contract (console-kit/API.md, version 1) over this site's
// data, the same kit and contract as the owner's other sites. The kit itself is
// vendored unchanged in public/_admin/console and served under /console/.
//
// People are the accounts (users + their community profiles); roles are the
// five fixed tiers in roles.js (owner, super admin, admin, assistant admin,
// member); invitations; streaks are the spotting streaks; the audit log is
// admin_audit. Staff act only on people in a lower tier. Every non-GET must carry
// X-Requested-With: console and, when sent, the admin host's own Origin.
// Errors are { ok:false, code, error } with an exact sentence.
import { session, json as plainJson, COOKIE, sha256 } from "./lib.js";
import { RANK, ROLE_LABEL, ROLE_TONE, ROLE_INFO, STAFF, ROLES, CAPS, rank, grantable } from "./roles.js";
import { newToken, inviteLink, sendInviteEmail } from "./invites.js";
import { roleOf, handleError, ELIGIBLE } from "./community.js";
import { resolveReports, REPORT_REASONS } from "./moderation.js";
import { chatDeletes, ROOMS } from "./chat.js";
import { providerName } from "./passkey-providers.js";
import { weekInfo, tierFor } from "../public/js/stats.js";

const API = "/api/console";
const DAY = 864e5;
const MAX_BODY = 16384;
const HEADERS = {
  "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
};
const SITE_NAME = "All Plates in All States";

class ConsoleError extends Error {
  constructor(status, code, sentence, extra = {}) { super(sentence); this.status = status; this.code = code; this.extra = extra; }
}
const fail = (status, code, sentence, extra) => { throw new ConsoleError(status, code, sentence, extra); };
const json = (value, status = 200) => new Response(JSON.stringify({ ok: true, ...value }), { status, headers: HEADERS });
const errorResponse = (e) => new Response(JSON.stringify({ ok: false, code: e.code, error: e.message, ...e.extra }), { status: e.status, headers: HEADERS });
const iso = (ms) => (ms == null || ms === 0 ? null : new Date(ms).toISOString());


export const FEATURES = {
  overview: true, people: true, roles: true, invitations: true, streaks: true, settings: false, security: false,
  ip_allowlist: false, deny_list: false, country_rule: false, devices: false, sessions: true, audit: true, alerts: false,
  people_create: false, people_delete: true, people_email: false, people_phones: false, people_permissions: false,
  people_account_type: false, people_multi_role: false, people_lock: false, people_disable: false,
  mfa_email_toggle: false, mfa_require: false, access_requests: false, roles_rank: false,
  streak_restores: false, ip_tiers: false, ip_link_person: false, deny_auto: false, deny_expiry: false,
  country_deny_mode: false, device_approval: false, device_block: false, visitors_detail: false, visitors_export: false,
  audit_revert: false, audit_verify: false, audit_export: false, alerts_test: false,
  export_audit: true,
};

/* ------------------------------------------------------------------ */
// The admin host's own routes: the console API, its sign-out, and the staff check.
export async function handleConsole(req, env, url) {
  try {
    if (req.method !== "GET") {
      if (req.headers.get("x-requested-with") !== "console") fail(403, "csrf", "This request did not come from the console. Reload the page.");
      const origin = req.headers.get("origin");
      if (origin && new URL(origin).host !== url.host) fail(403, "csrf", `This request came from ${origin}, not the console. Reload the page.`);
      if (Number(req.headers.get("content-length") || 0) > MAX_BODY) fail(413, "validation", "That request is too large.");
    }
    const s = await session(req, env);
    if (!s) fail(401, "unauthenticated", "Sign in to use the console.");
    const role = await roleOf(env, s.email);
    if (!role) fail(403, "forbidden", `${s.email} is not on this site's staff.`);
    const admin = { id: s.user_id, email: s.email, role, token: s.token_hash };
    const body = ["POST", "PATCH", "PUT"].includes(req.method) ? await readBody(req) : null;
    const caps = CAPS[role] || [];
    const c = { req, env, url, admin, now: Date.now(), body, ip: req.headers.get("cf-connecting-ip") || null, owner: role === "owner", caps, full: caps.includes("emails.full") };
    if (url.pathname === "/sign-out-console") return signOut(c);
    return await route(c);
  } catch (e) {
    if (e instanceof ConsoleError) return errorResponse(e);
    console.error("console request failed", e?.stack || e);
    return errorResponse(new ConsoleError(500, "server_error", `The server failed on this request (${e?.name || "Error"}). Try again.`));
  }
}

async function readBody(req) {
  const text = await req.text();
  if (!text) return {};
  if (text.length > MAX_BODY) fail(413, "validation", "That request is too large.");
  try { const v = JSON.parse(text); return v && typeof v === "object" ? v : {}; }
  catch { fail(400, "validation", "The request body is not JSON."); }
}

const WHO = { "people.role": "Admins and above", "people.suspend": "Admins and above", "sessions.view": "Admins and above", "sessions.revoke": "Admins and above", "invites.view": "Admins and above", "invites.manage": "Admins and above", "people.delete": "Super admins and the owner" };
function need(c, cap) {
  if (!c.caps.includes(cap)) fail(403, "forbidden", `${WHO[cap] || "Higher tiers"} can do that; you are ${ROLE_LABEL[c.admin.role]}.`, { perm: cap });
}

async function route(c) {
  const path = c.url.pathname.slice(API.length).replace(/\/+$/, "") || "/";
  const M = c.req.method;
  const m = (re) => re.exec(path);
  let p;
  if (M === "GET" && path === "/bootstrap") return bootstrap(c);
  if (M === "GET" && path === "/overview") return overview(c);
  if (M === "GET" && path === "/events") return json({ items: [], next_cursor: null });
  if (M === "GET" && path === "/people") return people(c);
  if ((p = m(/^\/people\/(\d+)$/))) {
    if (M === "GET") return person(c, +p[1]);
    if (M === "PATCH") return editPerson(c, +p[1]);
    if (M === "DELETE") return deletePerson(c, +p[1]);
  }
  if ((p = m(/^\/people\/(\d+)\/(status|roles|sessions\/revoke|mfa\/totp\/reset)$/)) && M === "POST") return personAction(c, +p[1], p[2]);
  if ((p = m(/^\/people\/(\d+)\/mfa\/passkeys\/([A-Za-z0-9_-]{8,400})$/)) && M === "DELETE") return passkeyRemove(c, +p[1], p[2]);
  if ((p = m(/^\/people\/(\d+)\/mfa\/passkeys\/([A-Za-z0-9_-]{8,400})$/)) && M === "PATCH") return passkeyRename(c, +p[1], p[2]);
  if (M === "GET" && path === "/invitations") return invitations(c);
  if (M === "POST" && path === "/invitations") return inviteCreate(c);
  if ((p = m(/^\/invitations\/(\d+)\/resend$/)) && M === "POST") return inviteResend(c, +p[1]);
  if ((p = m(/^\/invitations\/(\d+)$/)) && M === "DELETE") return inviteRevoke(c, +p[1]);
  if ((p = m(/^\/people\/(\d+)\/([a-z/-]+)$/))) fail(501, "unsupported", `This site has no ${p[2].replace(/[-/]/g, " ")} for a person.`);
  if (M === "GET" && path === "/roles") return roles(c);
  if (path.startsWith("/roles")) fail(501, "unsupported", "This site's roles are fixed: owner, super admin, admin, assistant admin and member.");
  if (M === "GET" && path === "/streaks") return streaks(c);
  if (M === "GET" && path === "/sessions") return sessionsList(c);
  if ((p = m(/^\/sessions\/(\d+)$/)) && M === "DELETE") return sessionEnd(c, +p[1]);
  if (M === "GET" && path === "/audit") return auditList(c);
  if ((p = m(/^\/audit\/(\d+)$/)) && M === "GET") return auditOne(c, +p[1]);
  if (M === "POST" && path === "/exports") return exported(c);
  fail(404, "not_found", `There is no console endpoint ${M} ${path}.`);
}

/* ---------- shared ---------- */
const personRef = (id, email, name) => (id == null ? null : { id: String(id), name: name || email || `account ${id}`, ...(email ? { username: email } : {}) });
const mask = (e) => String(e || "").replace(/^(.).*(@.*)$/, "$1•••$2");

async function audit(c, { action, targetType, target, reason }) {
  const row = await c.env.DB.prepare(
    "INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?) RETURNING id"
  ).bind(c.now, c.admin.id, c.admin.email, action, targetType, String(target), reason ?? null, c.ip).first();
  return row?.id ?? null;
}

function limitOf(url, fallback = 50) { const n = Number(url.searchParams.get("limit")); return Number.isInteger(n) && n > 0 ? Math.min(n, 200) : fallback; }
function cursorOf(url) { const n = Number(url.searchParams.get("cursor")); return Number.isInteger(n) && n > 0 ? n : 0; }

/* ---------- bootstrap / overview ---------- */
async function bootstrap(c) {
  const { admin, env } = c;
  const prof = await env.DB.prepare("SELECT handle FROM profiles WHERE user_id = ?").bind(admin.id).first();
  return json({
    api: 1,
    me: { id: String(admin.id), name: prof?.handle ?? admin.email, username: admin.email, email: admin.email, role: admin.role, role_label: ROLE_LABEL[admin.role] },
    is_owner: c.owner,
    perms: c.caps,
    site: {
      name: `${SITE_NAME} admin`, domain: env.CANONICAL_HOST, timezone: "America/New_York",
      login_url: "/sign-in", home_url: `https://${env.CANONICAL_HOST}/`,
      sign_out_url: "/sign-out-console", person_noun: "player", people_noun: "players",
    },
    features: FEATURES,
    your_ip: c.ip,
    counts: await sidebarCounts(env),
    links: [{ label: "The site", href: `https://${env.CANONICAL_HOST}/` }, { label: "Changelog", href: "https://github.com/chaimyuirbrief/allplatesinallstates/blob/main/CHANGELOG.md" }],
    enums: {
      statuses: [
        { value: "active", label: "Active", tone: "ok" },
        { value: "unconfirmed", label: "Email not confirmed", tone: "muted" },
        { value: "hidden", label: "Hidden from leaderboards", tone: "warn" },
        { value: "suspended", label: "Suspended", tone: "danger" },
      ],
    },
  });
}

async function sidebarCounts(env) {
  const r = await env.DB.prepare("SELECT (SELECT count(*) FROM users WHERE suspended_at IS NOT NULL) AS people").first();
  return Object.fromEntries(Object.entries(r).filter(([, n]) => n > 0));
}

async function overview(c) {
  const { env, now } = c;
  const week = weekInfo(now).key;
  const r = await env.DB.prepare(
    `SELECT (SELECT count(*) FROM users) AS accounts,
            (SELECT count(*) FROM users WHERE verified_at IS NOT NULL) AS confirmed,
            (SELECT count(*) FROM users WHERE created_at > ?1) AS new_week,
            (SELECT count(DISTINCT user_id) FROM sessions WHERE expires_at > ?2 AND last_seen > ?3) AS online,
            (SELECT count(*) FROM users WHERE suspended_at IS NOT NULL) AS suspended,
            (SELECT count(*) FROM profiles WHERE ${ELIGIBLE}) AS players,
            (SELECT count(*) FROM profiles WHERE week_key = ?4 AND week_xp > 0) AS active_week,
            (SELECT count(*) FROM profiles WHERE streak_until > ?2 AND streak > 0) AS streaking,
            (SELECT count(*) FROM profiles WHERE hidden = 1) AS hidden,
            (SELECT count(*) FROM profiles WHERE chat_muted_at IS NOT NULL) AS muted,
            (SELECT coalesce(sum(sightings), 0) FROM profiles) AS sightings,
            (SELECT coalesce(sum(states_complete), 0) FROM profiles) AS states_complete,
            (SELECT count(*) FROM users WHERE verified_at IS NULL) AS unconfirmed,
            (SELECT coalesce(avg(sightings), 0) FROM profiles WHERE sightings > 0) AS avg_sightings,
            (SELECT coalesce(max(sightings), 0) FROM profiles) AS best_sightings,
            (SELECT count(*) FROM profiles WHERE sightings > 0) AS spotters,
            (SELECT coalesce(sum(xp), 0) FROM profiles) AS xp,
            (SELECT coalesce(max(best_streak), 0) FROM profiles) AS best_streak`
  ).bind(now - 7 * DAY, now, now - DAY, week).first();
  const staff = (await env.DB.prepare("SELECT r.email, r.role, u.verified_at FROM roles r LEFT JOIN users u ON u.email = r.email").all()).results;
  const openReports = await env.DB.prepare("SELECT count(*) AS n, count(DISTINCT target_id) AS players FROM reports WHERE resolved_at IS NULL").first();
  const ownerConfirmed = staff.some((s) => s.role === "owner" && s.verified_at);
  const posture = [
    ownerConfirmed ? { severity: "ok", title: "The owner's account is confirmed." } : { severity: "warn", title: "The owner's email has no confirmed account yet.", detail: "Sign up on the site with the owner's address." },
    env.EMAIL ? { severity: "ok", title: `Sign-up and reset codes are sent from ${env.EMAIL_FROM} through Cloudflare Email Sending.` }
      : { severity: "danger", title: "No email binding: sign-up codes cannot be sent." },
    env.ACCOUNTS_KEY ? { severity: "ok", title: "The accounts key (ACCOUNTS_KEY) is set." } : { severity: "danger", title: "ACCOUNTS_KEY is not set." },
    { severity: "ok", title: `Weekly leaderboard: week of ${week}, resets Monday 00:00 UTC.` },
  ];
  return json({
    stats: [
      { key: "reports", label: "Open reports", value: openReports.players, sub: openReports.players ? `${openReports.n} report${openReports.n === 1 ? "" : "s"} waiting · review within 24 h` : "Nothing to review", href: "#people?status=reported", tone: openReports.players ? "warn" : undefined },
      { key: "people", label: "Accounts", value: r.accounts, sub: `${r.new_week} new this week`, href: "#people" },
      { key: "confirmed", label: "Confirmed", value: r.confirmed, href: "#people?status=active" },
      { key: "online", label: "Active in 24 h", value: r.online, href: "#sessions" },
      { key: "players", label: "On leaderboards", value: r.players, href: "#streaks" },
      { key: "active_week", label: "Spotting this week", value: r.active_week },
      { key: "streaking", label: "Live streaks", value: r.streaking, href: "#streaks" },
      { key: "sightings", label: "Plates logged", value: r.sightings, sub: `${r.states_complete} states completed` },
      { key: "avg_completion", label: "Average board completion", value: r.avg_sightings / 2500, format: "percent", sub: `of 2,500 combinations, across ${r.spotters} spotter${r.spotters === 1 ? "" : "s"}` },
      { key: "best_completion", label: "Best board completion", value: r.best_sightings / 2500, format: "percent", sub: `${r.best_sightings.toLocaleString()} of 2,500` },
      { key: "best_streak", label: "Longest streak ever", value: r.best_streak, sub: "days", href: "#streaks" },
      { key: "xp", label: "XP earned, all players", value: r.xp },
    ],
    posture,
    queue: [
      r.muted ? { label: "Players muted in chat", count: r.muted, href: "#people?status=muted", tone: "warn" } : null,
      r.hidden ? { label: "Players hidden from leaderboards", count: r.hidden, href: "#people?status=hidden", tone: "warn" } : null,
      r.suspended ? { label: "Suspended accounts", count: r.suspended, href: "#people?status=suspended", tone: "muted" } : null,
      r.unconfirmed ? { label: "Sign-ups waiting for their email code", count: r.unconfirmed, href: "#people?status=unconfirmed", tone: "muted" } : null,
    ].filter(Boolean),
    events: [],
  });
}

/* ---------- people ---------- */
const PERSON_COLUMNS = `u.id, u.email, u.verified_at, u.created_at, u.suspended_at, u.suspended_reason, u.notes,
  CASE WHEN u.verified_at IS NOT NULL THEN r.role END AS role,
  p.handle, p.home, p.public, p.hidden, p.sightings, p.states_complete, p.xp, p.streak, p.best_streak, p.streak_until, p.week_key, p.week_xp, p.badges, p.updated_at,
  (SELECT max(created_at) FROM sessions WHERE user_id = u.id) AS last_login,
  (SELECT max(last_seen) FROM sessions WHERE user_id = u.id) AS last_seen,
  (SELECT count(*) FROM sessions WHERE user_id = u.id AND expires_at > ?1) AS live,
  (SELECT count(*) FROM passkeys WHERE user_id = u.id) AS pk, (u.totp_secret IS NOT NULL) AS totp, u.totp_created_at,
  (SELECT count(*) FROM reports WHERE target_id = u.id AND resolved_at IS NULL) AS open_reports, p.held_at, p.guidelines_at,
  p.chat_muted_at, p.dm_open, u.age_confirmed_at,
  (SELECT count(*) FROM reports WHERE target_id = u.id AND resolved_at IS NULL AND message_id IS NOT NULL) AS open_message_reports`;
const PERSON_FROM = "FROM users u LEFT JOIN roles r ON r.email = u.email LEFT JOIN profiles p ON p.user_id = u.id";

function statusOf(a) {
  if (a.suspended_at) return "suspended";
  if (!a.verified_at) return "unconfirmed";
  if (a.hidden) return "hidden";
  return "active";
}

function summary(c, a) {
  const role = a.role ?? "member";
  const alive = a.streak_until > c.now;
  return {
    id: String(a.id), name: a.handle ?? (c.full ? a.email : mask(a.email)), username: a.handle ?? undefined,
    email: c.full ? a.email : mask(a.email),
    role: { value: role, label: ROLE_LABEL[role], tone: ROLE_TONE[role] },
    status: statusOf(a), online: a.live > 0 && a.last_seen > c.now - DAY,
    last_seen_at: iso(a.last_seen), last_login_at: iso(a.last_login), created_at: iso(a.created_at),
    mfa: [a.pk ? "passkey" : null, a.totp ? "totp" : null].filter(Boolean),
    streak: { current: alive ? a.streak || 0 : 0, longest: a.best_streak || 0, alive },
    flags: !a.pk && !a.totp && a.verified_at ? ["mfa_missing"] : [],
  };
}

async function people(c) {
  need(c, "people.view");
  const { url, env, now } = c;
  const q = (url.searchParams.get("q") ?? "").trim().slice(0, 100);
  const status = url.searchParams.get("status") || "";
  const role = url.searchParams.get("role") || "";
  const sort = url.searchParams.get("sort") || "created";
  const limit = limitOf(url), offset = cursorOf(url);
  const like = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
  // Assistant admins search by player name; admins and above by email too.
  const where = [c.full ? "(?2 = '' OR u.email LIKE ?3 ESCAPE '\\' OR p.handle LIKE ?3 ESCAPE '\\')" : "(?2 = '' OR p.handle LIKE ?3 ESCAPE '\\')"];
  const statusSql = {
    active: "u.suspended_at IS NULL AND u.verified_at IS NOT NULL AND coalesce(p.hidden, 0) = 0",
    suspended: "u.suspended_at IS NOT NULL",
    unconfirmed: "u.verified_at IS NULL",
    hidden: "p.hidden = 1 OR p.held_at IS NOT NULL",
    reported: "EXISTS (SELECT 1 FROM reports x WHERE x.target_id = u.id AND x.resolved_at IS NULL)",
    muted: "p.chat_muted_at IS NOT NULL",
  }[status];
  if (statusSql) where.push(`(${statusSql})`);
  if (url.searchParams.get("flag") === "mfa_missing") where.push("(u.verified_at IS NOT NULL AND u.totp_secret IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id))");
  if (role === "member") where.push("(r.role IS NULL OR u.verified_at IS NULL)");
  else if (STAFF.includes(role)) where.push(`(r.role = '${role}' AND u.verified_at IS NOT NULL)`);
  const order = { name: "coalesce(p.handle, u.email) COLLATE NOCASE", last_seen: "last_seen DESC", created: "u.id DESC" }[sort] ?? "u.id DESC";
  const W = where.join(" AND ");
  const [{ results }, total] = await Promise.all([
    env.DB.prepare(`SELECT ${PERSON_COLUMNS} ${PERSON_FROM} WHERE ${W} ORDER BY ${order} LIMIT ?4 OFFSET ?5`).bind(now, q, like, limit + 1, offset).all(),
    env.DB.prepare(`SELECT count(*) AS n ${PERSON_FROM} WHERE ${W}`).bind(now, q, like).first(),
  ]);
  return json({
    total: total.n,
    next_cursor: results.length > limit ? String(offset + limit) : null,
    items: results.slice(0, limit).map((a) => summary(c, a)),
    filters: {
      statuses: ["active", "unconfirmed", "hidden", "suspended", "reported", "muted"].map((v) => ({ value: v, label: v === "reported" ? "Reported (open reports)" : v === "muted" ? "Muted in chat" : v[0].toUpperCase() + v.slice(1) })),
      roles: ROLES.map((v) => ({ value: v, label: ROLE_LABEL[v] })),
    },
  });
}

async function loadPerson(c, id) {
  const a = await c.env.DB.prepare(`SELECT ${PERSON_COLUMNS} ${PERSON_FROM} WHERE u.id = ?2`).bind(c.now, id).first();
  if (!a) fail(404, "not_found", `There is no account ${id}.`);
  return a;
}

function actionsFor(c, a) {
  const self = a.id === c.admin.id;
  const no = (reason) => ({ allowed: false, reason });
  const yes = { allowed: true };
  const can = (cap, who) => (c.caps.includes(cap) ? yes : no(`${who} can do that.`));
  const tier = a.role ?? "member";
  const staff = rank(tier) < RANK.member;
  // Only someone in a higher tier acts on an account.
  const protectedAcct = self ? null : rank(tier) <= rank(c.admin.role) ? no(`${ROLE_LABEL[tier]} accounts are managed by a higher tier than ${ROLE_LABEL[c.admin.role]}.`) : null;
  return {
    edit: protectedAcct ?? yes,
    role: self ? no("You cannot change your own role.") : tier === "owner" ? no("The owner's role is set by hand in the database.") : !a.verified_at ? no("A role is given to a confirmed account. Invite them instead.") : protectedAcct ?? can("people.role", "Admins and above"),
    suspend: self ? no("You cannot suspend yourself.") : protectedAcct ?? can("people.suspend", "Admins and above"),
    activate: protectedAcct ?? yes,
    hide: self ? no("Change your own visibility in the app.") : protectedAcct ?? yes,
    delete: self ? no("Delete your own account from the app.") : staff ? no("Remove the staff role first.") : protectedAcct ?? can("people.delete", "Super admins and the owner"),
    sessions_revoke: protectedAcct ?? can("sessions.revoke", "Admins and above"),
    lock: no("This site has no account locks."), unlock: no("This site has no account locks."),
    reset_password: no("Players reset their own password with an emailed code."), force_change: no("Not used on this site."),
    mfa_reset: protectedAcct ?? can("people.suspend", "Admins and above"),
    passkey_remove: protectedAcct ?? can("people.suspend", "Admins and above"),
    passkey_rename: self ? yes : protectedAcct ?? can("people.suspend", "Admins and above"),
    totp_reset: protectedAcct ?? can("people.suspend", "Admins and above"),
    ip_allow: no("This site has no IP allowlist."), ip_block: no("This site has no deny list."),
    streak_set: no("Streaks come from the plates a player spots."), streak_grant: no("Players restore their own streak in the app (3 a month)."),
    email: no("This site doesn't send staff email to players."),
  };
}

async function person(c, id) {
  need(c, "people.view");
  const { env, now } = c;
  const a = await loadPerson(c, id);
  const [sessions, activity, passkeys, reports] = await Promise.all([
    env.DB.prepare("SELECT rowid AS id, device, created_at, last_seen, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen DESC").bind(id, now).all(),
    env.DB.prepare("SELECT * FROM admin_audit WHERE (target_type = 'account' AND target_id = ?1) OR actor_id = ?2 ORDER BY created_at DESC, id DESC LIMIT 50").bind(String(id), id).all(),
    env.DB.prepare("SELECT id, label, aaguid, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(id).all(),
    env.DB.prepare("SELECT x.*, p.handle AS by_handle FROM reports x LEFT JOIN profiles p ON p.user_id = x.reporter_id WHERE x.target_id = ? AND x.resolved_at IS NULL ORDER BY x.created_at DESC LIMIT 25").bind(id).all(),
  ]);
  // Staff see a player's recent forum posts. Private chats stay private: staff see a private
  // message only when someone in that chat reports it (the report keeps a copy).
  const posts = (await env.DB.prepare("SELECT id, room, body, created_at, hidden_at, hidden_why FROM chat_messages WHERE user_id = ? AND room IS NOT NULL ORDER BY id DESC LIMIT 10").bind(id).all()).results;
  const roomName = (k) => ROOMS.find((r) => r.key === k)?.name || k;
  const role = a.role ?? "member";
  const alive = a.streak_until > now;
  const week = weekInfo(now).key;
  const s = summary(c, a);
  return json({
    person: {
      ...s,
      notes: a.notes ?? "",
      status_reason: a.suspended_reason ?? null,
      password: "set",
      // Game facts (shown in the record's details).
      details: [
        { label: "Road name", value: a.handle ?? "— (not on leaderboards)" },
        { label: "Home state", value: a.home ?? "—" },
        { label: "Tier", value: tierFor(a.sightings || 0).name },
        { label: "Sightings", value: String(a.sightings || 0) + " / 2,500" },
        { label: "States completed", value: String(a.states_complete || 0) + " / 50" },
        { label: "XP", value: String(a.xp || 0) },
        { label: "XP this week", value: String(a.week_key === week ? a.week_xp : 0) },
        { label: "Badges", value: String(a.badges || 0) + " / 16" },
        { label: "Leaderboards", value: a.hidden ? "Hidden by staff" : a.held_at ? "Held after reports, until reviewed" : a.public === 0 ? "Opted out" : a.handle ? "Shown" : "No name yet" },
        { label: "Community Guidelines", value: a.guidelines_at ? `Agreed ${new Date(a.guidelines_at).toISOString().slice(0, 10)}` : "Not agreed yet" },
        { label: "Open reports", value: a.open_reports ? `${a.open_reports}. To close them: rename or clear the road name, hide or suspend the player, or set “Reports” to Reviewed in Edit.` : "None" },
        ...reports.results.map((x) => ({
          label: `${x.message_id ? "Chat report" : "Report"} · ${new Date(x.created_at).toISOString().slice(0, 16).replace("T", " ")} UTC`,
          value: `${REPORT_REASONS[x.reason] || x.reason}${x.message_body ? ` · message: “${x.message_body}”` : ""}${x.handle && x.handle !== a.handle ? ` (name then: ${x.handle})` : ""}${x.details ? ` — reporter says: “${x.details}”` : ""} · from ${x.reporter_id ? x.by_handle || "a signed-in player" : "a visitor"}`,
        })),
        { label: "Chat", value: `${a.chat_muted_at ? `Muted since ${new Date(a.chat_muted_at).toISOString().slice(0, 10)}` : "Allowed"} · ${a.age_confirmed_at ? "confirmed 13+" : "hasn't confirmed 13+ yet"} · private chat requests ${a.dm_open === 0 ? "off" : "on"}` },
        ...posts.map((m) => ({
          label: `Post in ${roomName(m.room)} · ${new Date(m.created_at).toISOString().slice(0, 16).replace("T", " ")} UTC`,
          value: `“${m.body}”${m.hidden_at ? ` (taken down: ${m.hidden_why === "staff" ? "by staff" : m.hidden_why === "reports" ? "reported by several players" : REPORT_REASONS[m.hidden_why] || m.hidden_why})` : ""}`,
        })),
        { label: "Last sync", value: a.updated_at ? new Date(a.updated_at).toISOString() : "never" },
      ],
    },
    fields: [
      { key: "name", label: "Road name", type: "text", value: a.handle ?? "", maxlength: 20, optional: true, description: "Shown on leaderboards. 3–20 letters, numbers or underscores. Clear it to take the player off the leaderboards until they pick a new one." },
      { key: "email", label: "Email", type: "email", value: s.email, editable: false, description: "The player's sign-in address." },
      { key: "notes", label: "Staff notes", type: "textarea", value: a.notes ?? "", maxlength: 2000, optional: true },
      ...(a.open_reports ? [{ key: "reports", label: "Reports", type: "select", value: "open", options: [
        { value: "open", label: `Leave open (${a.open_reports})` },
        { value: "reviewed", label: "Reviewed: no action needed (closes them, lifts any hold, puts back reported messages)" },
        ...(a.open_message_reports ? [{ value: "remove", label: "Remove the reported chat messages and close the reports" }] : []),
      ], description: "Renaming, clearing the name, hiding or suspending the player also closes the reports (reported messages stay taken down)." }] : []),
      { key: "chat", label: "Chat", type: "select", value: a.chat_muted_at ? "muted" : "allowed", options: [
        { value: "allowed", label: "Allowed" },
        { value: "muted", label: "Muted: can read forums they joined, can't post or start private chats" },
      ], description: "The chat filter mutes a player automatically after repeated sexual content, and a child-safety report mutes them until reviewed." },
    ],
    access: {
      roles: [{ id: role, name: ROLE_LABEL[role] }],
      role_options: [...new Set([role, ...grantable(c.admin.role)])].sort((x, y) => rank(x) - rank(y)).map((r) => ({ id: r, name: ROLE_LABEL[r] })),
      multi: false,
      editable: actionsFor(c, a).role.allowed,
      note: "Tiers, highest first: Owner, Super admin, Admin, Assistant admin, Member. You can give roles below your own and act on people below your tier.",
    },
    mfa: {
      required: false, require_editable: false,
      methods: [
        { kind: "passkey", enrolled: a.pk > 0, items: passkeys.results.map((k) => ({ id: k.id, name: k.label, label: providerName(k.aaguid) && providerName(k.aaguid) !== k.label ? `${k.label} (${providerName(k.aaguid)})` : k.label, created_at: iso(k.created_at), last_used_at: iso(k.last_used_at) })) },
        { kind: "totp", enrolled: !!a.totp, created_at: iso(a.totp_created_at) },
        { kind: "email", enrolled: true, toggle: false, detail: "Always offered last, as the fallback." },
      ],
    },
    sessions: sessions.results.map((x) => sessionJson(c, x, a)),
    ips: [],
    streak: { current: alive ? a.streak : 0, longest: a.best_streak || 0, alive, hours_left: alive ? Math.round((a.streak_until - now) / 36e5) : 0, expires_at: alive ? iso(a.streak_until) : null },
    activity: activity.results.map(auditJson),
    actions: actionsFor(c, a),
  });
}

function sessionJson(c, s, a) {
  return {
    id: String(s.id), person: personRef(a.id ?? a.user_id, c.full ? a.email : mask(a.email), a.handle), ip: null, country: null,
    device: { id: String(s.id), label: s.device || "Browser" }, created_at: iso(s.created_at), last_seen_at: iso(s.last_seen ?? s.created_at),
    expires_at: iso(s.expires_at), active: s.expires_at > c.now, current: s.token_hash ? s.token_hash === c.admin.token : false, mfa: null,
  };
}

async function editPerson(c, id) {
  need(c, "people.edit");
  const a = await loadPerson(c, id);
  const may = actionsFor(c, a).edit;
  if (!may.allowed) fail(403, "forbidden", may.reason);
  const changed = [];
  if (c.body.name != null && c.body.name !== (a.handle ?? "")) {
    const h = String(c.body.name).trim();
    await c.env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(id).run();
    if (!h) {
      await c.env.DB.prepare("UPDATE profiles SET handle = NULL, handle_lc = NULL WHERE user_id = ?").bind(id).run();
      await audit(c, { action: "clear_name", targetType: "account", target: id, reason: `cleared "${a.handle ?? ""}"` });
      if (a.open_reports) await resolveReports(c.env, id, c.admin.id, "name_cleared");
      changed.push("road name cleared");
    } else {
      const err = handleError(h);
      if (err) fail(400, "validation", err, { field: "name" });
      const taken = await c.env.DB.prepare("SELECT user_id FROM profiles WHERE handle_lc = ? AND user_id != ?").bind(h.toLowerCase(), id).first();
      if (taken) fail(409, "conflict", `Another player is called ${h}.`, { field: "name" });
      await c.env.DB.prepare("UPDATE profiles SET handle = ?, handle_lc = ? WHERE user_id = ?").bind(h, h.toLowerCase(), id).run();
      await audit(c, { action: "rename_player", targetType: "account", target: id, reason: `"${a.handle ?? ""}" → "${h}"` });
      if (a.open_reports) await resolveReports(c.env, id, c.admin.id, "renamed");
      changed.push(`road name to "${h}"`);
    }
  }
  if (c.body.notes != null && c.body.notes !== (a.notes ?? "")) {
    const notes = String(c.body.notes).slice(0, 2000);
    await c.env.DB.prepare("UPDATE users SET notes = ? WHERE id = ?").bind(notes || null, id).run();
    await audit(c, { action: "edit_notes", targetType: "account", target: id, reason: "staff notes changed" });
    changed.push("notes");
  }
  if (c.body.reports === "reviewed" && a.open_reports) {
    await resolveReports(c.env, id, c.admin.id, "no_action");
    await audit(c, { action: "review_reports", targetType: "account", target: id, reason: `${a.open_reports} report(s) reviewed, no action needed` });
    changed.push("reports reviewed");
  }
  if (c.body.reports === "remove" && a.open_reports) {
    await resolveReports(c.env, id, c.admin.id, "messages_removed");
    await audit(c, { action: "remove_chat_messages", targetType: "account", target: id, reason: `${a.open_message_reports} reported chat message(s) removed` });
    changed.push("reported messages removed");
  }
  if (c.body.chat != null && (c.body.chat === "muted") !== !!a.chat_muted_at) {
    const mute = c.body.chat === "muted";
    await c.env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(id).run();
    await c.env.DB.prepare("UPDATE profiles SET chat_muted_at = ? WHERE user_id = ?").bind(mute ? c.now : null, id).run();
    await audit(c, { action: mute ? "mute_chat" : "unmute_chat", targetType: "account", target: id, reason: mute ? "chat muted" : "chat allowed again" });
    changed.push(mute ? "chat muted" : "chat allowed");
  }
  if (c.body.email != null && c.body.email !== a.email && c.owner) fail(400, "validation", "A player's email is not changed from the console.", { field: "email" });
  return json({ person: summary(c, await loadPerson(c, id)), changed });
}

async function deletePerson(c, id) {
  need(c, "people.delete");
  const a = await loadPerson(c, id);
  const may = actionsFor(c, a).delete;
  if (!may.allowed) fail(403, "forbidden", may.reason);
  await c.env.DB.batch(["progress", "profiles", "sessions", "codes", "passkeys", "auth_challenges", "contact_messages"].map((t) => c.env.DB.prepare(`DELETE FROM ${t} WHERE user_id = ?`).bind(id))
    .concat(
      c.env.DB.prepare("DELETE FROM blocks WHERE user_id = ?1 OR blocked_id = ?1").bind(id),
      ...chatDeletes(c.env, id),
      c.env.DB.prepare("DELETE FROM reports WHERE target_id = ?").bind(id),
      c.env.DB.prepare("UPDATE reports SET reporter_id = NULL WHERE reporter_id = ?").bind(id),
      c.env.DB.prepare("UPDATE admin_audit SET actor_email = '[deleted account]' WHERE actor_email = ?").bind(a.email),
      c.env.DB.prepare("UPDATE admin_audit SET reason = replace(reason, ?1, '[deleted account]') WHERE instr(reason, ?1) > 0").bind(a.email),
      c.env.DB.prepare("DELETE FROM invitations WHERE email = ?").bind(a.email),
      c.env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id),
    ));
  // No email in the log: the Privacy Policy promises a deleted account leaves only its number.
  await audit(c, { action: "delete_account", targetType: "account", target: id, reason: a.handle ? `road name was "${a.handle}"` : null });
  return json({});
}

async function personAction(c, id, what) {
  const a = await loadPerson(c, id);
  const acts = actionsFor(c, a);
  const ok = (k) => { if (!acts[k].allowed) fail(403, "forbidden", acts[k].reason); };
  const { env, now, body } = c;
  const reason = body.reason == null ? null : String(body.reason).trim().slice(0, 300) || null;
  if (what === "status") {
    need(c, "people.status");
    const status = String(body.status ?? "");
    if (status === "suspended") {
      ok("suspend");
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET suspended_at = ?, suspended_reason = ? WHERE id = ?").bind(now, reason, id),
        env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id),
      ]);
      await audit(c, { action: "suspend_account", targetType: "account", target: id, reason });
      if (a.open_reports) await resolveReports(env, id, c.admin.id, "suspended");
      return json({ status: "suspended" });
    }
    if (status === "hidden") {
      ok("hide");
      await env.DB.batch([
        env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(id),
        env.DB.prepare("UPDATE profiles SET hidden = 1 WHERE user_id = ?").bind(id),
      ]);
      await audit(c, { action: "hide_from_leaderboards", targetType: "account", target: id, reason });
      if (a.open_reports) await resolveReports(env, id, c.admin.id, "hidden");
      return json({ status: "hidden" });
    }
    if (status === "active") {
      ok("activate");
      if (a.suspended_at) need(c, "people.suspend");
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET suspended_at = NULL, suspended_reason = NULL WHERE id = ?").bind(id),
        env.DB.prepare("UPDATE profiles SET hidden = 0 WHERE user_id = ?").bind(id),
      ]);
      await audit(c, { action: "activate_account", targetType: "account", target: id, reason });
      return json({ status: "active" });
    }
    fail(400, "validation", `"${status}" is not a status this site sets: active, hidden or suspended.`, { field: "status" });
  }
  if (what === "roles") {
    need(c, "people.role");
    ok("role");
    const wanted = String((Array.isArray(body.role_ids) ? body.role_ids[0] : body.role) ?? "");
    const allowed = grantable(c.admin.role);
    if (!allowed.includes(wanted)) fail(400, "validation", `As ${ROLE_LABEL[c.admin.role]} you can give: ${allowed.map((r) => ROLE_LABEL[r]).join(", ")}.`, { field: "role_ids" });
    const current = a.role ?? "member";
    if (wanted === current) return json({});
    if (wanted === "member") await env.DB.prepare("DELETE FROM roles WHERE email = ? AND role != 'owner'").bind(a.email).run();
    else await env.DB.prepare("INSERT INTO roles (email, role, granted_at, granted_by) VALUES (?,?,?,?) ON CONFLICT(email) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at, granted_by = excluded.granted_by").bind(a.email, wanted, now, c.admin.id).run();
    await audit(c, { action: "set_role", targetType: "account", target: id, reason: `${ROLE_LABEL[current]} → ${ROLE_LABEL[wanted]}` });
    return json({});
  }
  if (what === "mfa/totp/reset") {
    need(c, "people.suspend");
    ok("totp_reset");
    await env.DB.prepare("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_counter = NULL, totp_created_at = NULL WHERE id = ?").bind(id).run();
    await audit(c, { action: "reset_authenticator", targetType: "account", target: id, reason });
    return json({});
  }
  if (what === "sessions/revoke") {
    need(c, "sessions.revoke");
    ok("sessions_revoke");
    const r = await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id).run();
    await audit(c, { action: "end_sessions", targetType: "account", target: id, reason: `${r.meta?.changes ?? 0} session(s)` });
    return json({ revoked: r.meta?.changes ?? 0 });
  }
  fail(404, "not_found", "Unknown action.");
}

async function passkeyRemove(c, id, pkId) {
  need(c, "people.suspend");
  const a = await loadPerson(c, id);
  const may = actionsFor(c, a).passkey_remove;
  if (!may.allowed) fail(403, "forbidden", may.reason);
  const r = await c.env.DB.prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ? RETURNING label").bind(pkId, id).first();
  if (!r) fail(404, "not_found", "That passkey is already gone.");
  await audit(c, { action: "remove_passkey", targetType: "account", target: id, reason: r.label || "unnamed passkey" });
  return json({});
}

// Anyone can name their own passkeys here (the app has the same option under More → Security);
// someone else's take the same rights as removing them.
async function passkeyRename(c, id, pkId) {
  const a = await loadPerson(c, id);
  if (a.id !== c.admin.id) need(c, "people.suspend");
  const may = actionsFor(c, a).passkey_rename;
  if (!may.allowed) fail(403, "forbidden", may.reason);
  const label = String(c.body?.label ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, 60);
  if (!label) fail(422, "validation", "Give it a name (up to 60 characters).");
  const r = await c.env.DB.prepare("UPDATE passkeys SET label = ? WHERE id = ? AND user_id = ? RETURNING id").bind(label, pkId, id).first();
  if (!r) fail(404, "not_found", "That passkey is gone.");
  if (a.id !== c.admin.id) await audit(c, { action: "rename_passkey", targetType: "account", target: id, reason: label });
  return json({ label });
}

/* ---------- roles ---------- */
const CATALOG = [
  { key: "console", label: "Use this console", group: "Console" },
  { key: "leaderboards.moderate", label: "Rename players and hide them from leaderboards", group: "Community" },
  { key: "emails.full", label: "See players' full email addresses", group: "People" },
  { key: "accounts.manage", label: "Suspend players and sign them out", group: "People", danger: true },
  { key: "invites.manage", label: "Invite people, and give roles below their own", group: "People", danger: true },
  { key: "accounts.delete", label: "Delete accounts", group: "People", danger: true },
  { key: "superadmins.manage", label: "Name super admins", group: "People", danger: true },
];
const ROLE_PERMS = {
  owner: CATALOG.map((p) => p.key),
  superadmin: ["console", "leaderboards.moderate", "emails.full", "accounts.manage", "invites.manage", "accounts.delete"],
  admin: ["console", "leaderboards.moderate", "emails.full", "accounts.manage", "invites.manage"],
  assistant_admin: ["console", "leaderboards.moderate"],
  member: [],
};
async function roles(c) {
  need(c, "roles.view");
  const { results } = await c.env.DB.prepare("SELECT r.role, count(*) AS n FROM roles r JOIN users u ON u.email = r.email AND u.verified_at IS NOT NULL GROUP BY r.role").all();
  const n = Object.fromEntries(results.map((r) => [r.role, r.n]));
  const total = (await c.env.DB.prepare("SELECT count(*) AS n FROM users").first()).n;
  const staffCount = STAFF.reduce((t, r) => t + (n[r] ?? 0), 0);
  return json({
    items: ROLES.map((key) => ({
      id: key, key, name: `${RANK[key]}. ${ROLE_LABEL[key]}`, description: ROLE_INFO[key], permissions: ROLE_PERMS[key],
      members: key === "member" ? total - staffCount : n[key] ?? 0, system: true, all: key === "owner", editable: false, deletable: false,
    })),
    catalog: CATALOG, can_manage: false,
    note: "Five fixed tiers, highest first. Staff act only on people below their tier and give only roles below their own. Invite someone from Invitations to give them a role when they confirm their email.",
  });
}

/* ---------- invitations ---------- */
const INVITE_DAYS_MAX = 30;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function inviteJson(c, r) {
  const status = r.status === "pending" && r.expires_at < c.now ? "expired" : r.status;
  return {
    id: String(r.id), email: c.full ? r.email : mask(r.email), name: r.name ?? null,
    role: { value: r.role, label: ROLE_LABEL[r.role] ?? r.role, tone: ROLE_TONE[r.role] ?? "muted" },
    status, delivery: r.delivery === "failed" ? "failed" : r.delivery ?? null,
    created_at: iso(r.created_at), expires_at: iso(r.expires_at), accepted_at: iso(r.accepted_at),
    invited_by: r.invited_by ? personRef(r.invited_by, c.full ? r.by_email : mask(r.by_email), r.by_handle) : null,
  };
}
const INVITE_SELECT = `SELECT i.*, bu.email AS by_email, bp.handle AS by_handle FROM invitations i
  LEFT JOIN users bu ON bu.id = i.invited_by LEFT JOIN profiles bp ON bp.user_id = i.invited_by`;
async function invitations(c) {
  need(c, "invites.view");
  const { url, env, now } = c;
  const limit = limitOf(url), offset = cursorOf(url);
  const status = url.searchParams.get("status") || "";
  const q = (url.searchParams.get("q") ?? "").trim().slice(0, 120);
  const st = { pending: "i.status = 'pending' AND i.expires_at > ?2", expired: "i.status = 'pending' AND i.expires_at <= ?2", accepted: "i.status = 'accepted'", revoked: "i.status = 'revoked'" }[status] ?? "1";
  const { results } = await env.DB.prepare(`${INVITE_SELECT} WHERE ${st} AND (?1 = '' OR i.email LIKE '%' || ?1 || '%' OR i.name LIKE '%' || ?1 || '%') ORDER BY i.id DESC LIMIT ?3 OFFSET ?4`)
    .bind(q, now, limit + 1, offset).all();
  return json({
    items: results.slice(0, limit).map((r) => inviteJson(c, r)),
    next_cursor: results.length > limit ? String(offset + limit) : null,
    roles: grantable(c.admin.role).map((r) => ({ value: r, label: ROLE_LABEL[r] })),
  });
}
async function issueInvite(c, { email, name, role, days, send }) {
  const { env, now } = c;
  const token = newToken();
  const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ? AND verified_at IS NOT NULL").bind(email).first();
  const inviter = (await env.DB.prepare("SELECT handle FROM profiles WHERE user_id = ?").bind(c.admin.id).first())?.handle || "The All Plates team";
  let delivery = "link";
  if (send) delivery = (await sendInviteEmail(env, { email, name, role, token, inviter, days, existing: !!existing })) ? "sent" : "failed";
  const row = await env.DB.prepare("INSERT INTO invitations (email, name, role, token_hash, created_at, expires_at, invited_by, delivery) VALUES (?,?,?,?,?,?,?,?) RETURNING id")
    .bind(email, name, role, await sha256(token), now, now + days * DAY, c.admin.id, delivery).first();
  // Someone who already has a confirmed account gets the role now.
  if (existing && role !== "member") {
    const cur = (await env.DB.prepare("SELECT role FROM roles WHERE email = ?").bind(email).first())?.role || "member";
    if (rank(role) < rank(cur)) {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO roles (email, role, granted_at, granted_by) VALUES (?,?,?,?) ON CONFLICT(email) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at, granted_by = excluded.granted_by").bind(email, role, now, c.admin.id),
        env.DB.prepare("UPDATE invitations SET status = 'accepted', accepted_at = ? WHERE id = ?").bind(now, row.id),
      ]);
    }
  }
  return { id: row.id, token, delivery };
}
async function inviteCreate(c) {
  need(c, "invites.manage");
  const b = c.body ?? {};
  const email = String(b.email ?? "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) fail(400, "validation", "Enter a valid email address.", { field: "email" });
  const name = String(b.name ?? "").trim().slice(0, 80) || null;
  const allowed = grantable(c.admin.role);
  const role = String(b.role ?? "member");
  if (!allowed.includes(role)) fail(400, "validation", `As ${ROLE_LABEL[c.admin.role]} you can invite as: ${allowed.map((r) => ROLE_LABEL[r]).join(", ")}.`, { field: "role" });
  const days = Number(b.expires_days ?? 7);
  if (!Number.isInteger(days) || days < 1 || days > INVITE_DAYS_MAX) fail(400, "validation", "The link lasts 1 to 30 days.", { field: "expires_days" });
  const cur = (await c.env.DB.prepare("SELECT r.role FROM roles r JOIN users u ON u.email = r.email WHERE r.email = ?").bind(email).first())?.role;
  if (cur && rank(cur) <= rank(c.admin.role)) fail(403, "forbidden", `${email} is already ${ROLE_LABEL[cur]}.`, { field: "email" });
  await c.env.DB.prepare("UPDATE invitations SET status = 'revoked' WHERE email = ? AND status = 'pending'").bind(email).run();
  const send = b.send_email !== false;
  const inv = await issueInvite(c, { email, name, role, days, send });
  await audit(c, { action: "invite", targetType: "invitation", target: inv.id, reason: `${email} as ${ROLE_LABEL[role]}${send ? (inv.delivery === "sent" ? ", emailed" : ", email failed") : ", link only"}` });
  return json({ id: String(inv.id), delivery: inv.delivery, ...(inv.delivery === "sent" ? {} : { link: inviteLink(c.env, inv.token) }) }, 201);
}
async function inviteResend(c, id) {
  need(c, "invites.manage");
  const r = await c.env.DB.prepare("SELECT * FROM invitations WHERE id = ?").bind(id).first();
  if (!r) fail(404, "not_found", `There is no invitation ${id}.`);
  if (r.status !== "pending") fail(409, "conflict", `That invitation is ${r.status}.`);
  if (!grantable(c.admin.role).includes(r.role)) fail(403, "forbidden", `Only a higher tier can invite as ${ROLE_LABEL[r.role]}.`);
  await c.env.DB.prepare("UPDATE invitations SET status = 'revoked' WHERE id = ?").bind(id).run();
  const days = Math.max(1, Math.round((r.expires_at - r.created_at) / DAY));
  const inv = await issueInvite(c, { email: r.email, name: r.name, role: r.role, days, send: true });
  await audit(c, { action: "invite_resend", targetType: "invitation", target: inv.id, reason: `${r.email} as ${ROLE_LABEL[r.role]}` });
  return json(inv.delivery === "sent" ? {} : { link: inviteLink(c.env, inv.token) });
}
async function inviteRevoke(c, id) {
  need(c, "invites.manage");
  const r = await c.env.DB.prepare("SELECT * FROM invitations WHERE id = ?").bind(id).first();
  if (!r) fail(404, "not_found", `There is no invitation ${id}.`);
  if (r.status === "accepted") fail(409, "conflict", "That invitation was accepted; change their role from their record instead.");
  await c.env.DB.prepare("UPDATE invitations SET status = 'revoked' WHERE id = ?").bind(id).run();
  await audit(c, { action: "invite_revoke", targetType: "invitation", target: id, reason: r.email });
  return json({});
}

/* ---------- streaks (the spotting streak leaderboard) ---------- */
async function streaks(c) {
  need(c, "streaks.view");
  const { env, now } = c;
  const { results } = await env.DB.prepare(
    `SELECT u.id, u.email, p.handle, p.streak, p.best_streak, p.streak_until FROM profiles p JOIN users u ON u.id = p.user_id
      WHERE u.suspended_at IS NULL AND (p.streak > 0 OR p.best_streak > 0)`
  ).all();
  const items = results.map((r) => {
    const alive = r.streak_until > now;
    return {
      person: personRef(r.id, c.full ? r.email : mask(r.email), r.handle), current: alive ? r.streak : 0, longest: r.best_streak, alive,
      hours_left: alive ? Math.round((r.streak_until - now) / 36e5) : 0, restores_used: 0, restores_left: 0, restore_to: null,
    };
  }).sort((x, y) => y.current - x.current || y.longest - x.longest);
  let rank = 0, last = null;
  items.forEach((it, i) => { if (it.current !== last) rank = i + 1; last = it.current; it.rank = rank; });
  const month = new Date(now).toISOString().slice(0, 7);
  return json({ month, timezone: "each player's own", items, restores_per_month: 0, can_set_self: false, settings_group: null });
}

/* ---------- sessions ---------- */
async function sessionsList(c) {
  need(c, "sessions.view");
  const { url, env, now } = c;
  const limit = limitOf(url), offset = cursorOf(url);
  const personId = Number(url.searchParams.get("person")) || null;
  const q = (url.searchParams.get("q") ?? "").trim() || null;
  const { results } = await env.DB.prepare(
    `SELECT s.rowid AS id, s.token_hash, s.user_id, s.device, s.created_at, s.last_seen, s.expires_at, u.email, p.handle
       FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN profiles p ON p.user_id = u.id
      WHERE s.expires_at > ?1 AND (?2 IS NULL OR s.user_id = ?2) AND (?3 IS NULL OR u.email LIKE '%' || ?3 || '%' OR p.handle LIKE '%' || ?3 || '%')
      ORDER BY s.last_seen DESC LIMIT ?4 OFFSET ?5`
  ).bind(now, personId, q, limit + 1, offset).all();
  return json({
    items: results.slice(0, limit).map((s) => sessionJson(c, s, { id: s.user_id, email: s.email, handle: s.handle })),
    next_cursor: results.length > limit ? String(offset + limit) : null,
  });
}

async function sessionEnd(c, id) {
  need(c, "sessions.revoke");
  const row = await c.env.DB.prepare(
    "SELECT s.rowid AS id, s.user_id, s.token_hash, r.role FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN roles r ON r.email = u.email WHERE s.rowid = ?"
  ).bind(id).first();
  if (!row) fail(404, "not_found", "That session has ended already.");
  if (row.user_id !== c.admin.id && rank(row.role) <= rank(c.admin.role)) fail(403, "forbidden", `${ROLE_LABEL[row.role ?? "member"]} sessions are ended by a higher tier.`);
  await c.env.DB.prepare("DELETE FROM sessions WHERE rowid = ?").bind(id).run();
  await audit(c, { action: "end_session", targetType: "account", target: row.user_id, reason: `session ${id}` });
  return json({ signed_out: row.token_hash === c.admin.token });
}

/* ---------- exports ---------- */
const EXPORT_FORMATS = ["txt", "json", "csv", "docx", "pdf", "html"];
function exportText(v, max) {
  if (typeof v !== "string") return null;
  const t = v.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return t ? (t.length > max ? `${t.slice(0, max - 1)}…` : t) : null;
}
async function exported(c) {
  const b = c.body ?? {};
  const section = exportText(b.section, 120);
  if (!section) fail(400, "validation", "Name the section that was exported.", { field: "section" });
  const title = exportText(b.title, 200);
  const format = typeof b.format === "string" ? b.format.toLowerCase() : "";
  if (!EXPORT_FORMATS.includes(format)) fail(400, "validation", "The format is one of TXT, JSON, CSV, DOCX, PDF or HTML.", { field: "format" });
  const rows = b.rows == null ? 0 : b.rows;
  if (!Number.isInteger(rows) || rows < 0 || rows > 1e7) fail(400, "validation", "The row count is a whole number from 0 to 10,000,000.", { field: "rows" });
  await audit(c, { action: "export", targetType: "section", target: title ?? section, reason: `Exported ${section} as ${format.toUpperCase()} (${rows} row${rows === 1 ? "" : "s"})` });
  return json({});
}

/* ---------- audit ---------- */
const CATEGORY = (action) => {
  if (action === "export") return "system";
  if (/sign_in|sign_out|session/.test(action)) return "sessions";
  if (/role|invit/.test(action)) return "roles";
  return "people";
};
function auditJson(m) {
  const severity = m.action === "rename_passkey" ? "notice" : /delete_account|set_role|invit|suspend|passkey|authenticator/.test(m.action) ? "warning" : /hide|clear_name|rename|end_session/.test(m.action) ? "notice" : "info";
  return {
    id: String(m.id), ts: iso(m.created_at), action: m.action, detail: m.reason ?? null, category: CATEGORY(m.action), severity, outcome: "success",
    actor: m.actor_id == null ? null : personRef(m.actor_id, m.actor_email),
    target: { type: m.target_type === "account" ? "person" : m.target_type, id: String(m.target_id), label: m.target_label ?? (m.target_type === "section" ? m.target_id : `${m.target_type} ${m.target_id}`) },
    ip: m.ip_addr ?? null,
  };
}
const AUDIT_SELECT = `SELECT m.*, coalesce(p.handle, tu.email) AS target_label FROM admin_audit m
  LEFT JOIN users tu ON m.target_type = 'account' AND tu.id = CAST(m.target_id AS INTEGER)
  LEFT JOIN profiles p ON p.user_id = tu.id`;
async function auditOne(c, id) {
  need(c, "audit.view");
  const m = await c.env.DB.prepare(`${AUDIT_SELECT} WHERE m.id = ?`).bind(id).first();
  if (!m) fail(404, "not_found", `There is no audit entry ${id}.`);
  return json({ entry: maskAudit(c, auditJson(m)) });
}
function maskAudit(c, e) {
  if (c.full) return e;
  if (e.actor?.username) e.actor = { ...e.actor, username: mask(e.actor.username), name: e.actor.name.includes("@") ? mask(e.actor.name) : e.actor.name };
  if (e.target?.label?.includes("@")) e.target = { ...e.target, label: mask(e.target.label) };
  if (e.detail?.includes("@")) e.detail = e.detail.replace(/[^\s"]+@[^\s"]+/g, mask);
  return e;
}
async function auditList(c) {
  need(c, "audit.view");
  const { url, env } = c;
  const limit = limitOf(url), offset = cursorOf(url);
  const p = (k) => url.searchParams.get(k) || null;
  const from = p("from") ? Date.parse(`${p("from")}T00:00:00Z`) : null;
  const to = p("to") ? Date.parse(`${p("to")}T23:59:59.999Z`) : null;
  const { results } = await env.DB.prepare(
    `${AUDIT_SELECT}
      WHERE (?1 IS NULL OR m.action LIKE '%' || ?1 || '%' OR m.reason LIKE '%' || ?1 || '%' OR m.target_id = ?1 OR m.actor_email LIKE '%' || ?1 || '%')
        AND (?2 IS NULL OR m.action = ?2) AND (?3 IS NULL OR m.actor_id = CAST(?3 AS INTEGER)) AND (?4 IS NULL OR m.target_id = ?4)
        AND (?5 IS NULL OR m.created_at >= ?5) AND (?6 IS NULL OR m.created_at <= ?6)
        AND (?9 IS NULL OR m.actor_id = CAST(?9 AS INTEGER) OR (m.target_type = 'account' AND m.target_id = ?9))
      ORDER BY m.created_at DESC, m.id DESC LIMIT ?7 OFFSET ?8`
  ).bind(p("q"), p("action"), p("actor"), p("target"), from, to, (p("category") || p("severity")) ? 1000 : limit + 1, offset, p("person")).all();
  let items = results.map((m) => maskAudit(c, auditJson(m)));
  const category = p("category"), severity = p("severity");
  if (category || severity) {
    items = items.filter((i) => (!category || i.category === category) && (!severity || i.severity === severity));
    return json({ items: items.slice(0, limit), next_cursor: null, can_revert: false, chained: false });
  }
  return json({
    items: items.slice(0, limit), next_cursor: results.length > limit ? String(offset + limit) : null,
    filters: { categories: ["people", "roles", "sessions", "system"].map((v) => ({ value: v, label: v[0].toUpperCase() + v.slice(1) })) },
    can_revert: false, chained: false,
  });
}

/* ---------- sign out ---------- */
async function signOut(c) {
  if (c.req.method !== "POST") fail(405, "method", "Sign out with POST.");
  await c.env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(c.admin.token).run();
  await audit(c, { action: "console_sign_out", targetType: "account", target: c.admin.id, reason: null });
  const res = json({});
  res.headers.append("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  return res;
}
