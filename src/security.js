// The site's security layer, shared by the Worker (src/worker.js) and the console
// (src/console_api.js, src/console_security.js):
//
//  - Settings (console_settings), with defaults here.
//  - The gate. The deny list (manual and automatic, with expiry) applies to the admin host
//    and to every API write on the site (sign-in, sign-up, reset, sync…). The IP allowlist,
//    the country rule and device blocks apply to the admin host ONLY: players are never
//    locked out of the game.
//  - Visitors: requests to the admin host and sign-in attempts anywhere, aggregated per
//    address per UTC day (one row each), so D1 writes stay bounded; pruned by the cron.
//  - The auto-blacklist: an address that keeps failing sign-ins, tries many accounts, walks
//    scanner paths on the admin host or scores hostile is put on the deny list for a while.
//    It never blocks an allowlisted address or one the owner or a super admin is signed in
//    from; it raises an alert instead.
//  - Admin devices: a __Host- device cookie on the admin host, and device approval.
//  - Security alerts, emailed to the owner and super admins.
import { matchesCidr } from "./ip.js";
import { b64u, sha256, hmac, sendMail, escHtml, getCookie } from "./lib.js";
import { writeAudit, seal } from "./audit.js";

export const DAY = 864e5;

/* ------------------------------------------------------------------ *
 * Settings
 * ------------------------------------------------------------------ */
export const SETTING_GROUPS = [
  { key: "access", label: "Admin console access", description: "These rules apply to the admin host (admin.allplatesinallstates.com) only. Players on the site and in the app are never affected." },
  { key: "autoblock", label: "Auto-blacklist", description: "Puts an address on the deny list on its own. The deny list covers the admin host and the site's sign-in, sign-up, password reset and other write requests. Allowlisted addresses, and addresses the owner or a super admin is signed in from, are never blocked automatically: an alert goes out instead." },
  { key: "alerts", label: "Security alerts", description: "Emails about security events, sent to the owner and super admins." },
  { key: "records", label: "Records", description: "How long security records are kept. The daily clean-up at 04:23 UTC removes older rows." },
];
export const SETTINGS = {
  admin_allowlist: { group: "access", type: "bool", dflt: false, label: "Only allowlisted addresses may reach the admin console", danger: true, confirm: "Change who can reach the admin console?",
    description: "When on, the admin host (sign-in page included) refuses every address that no IP allowlist entry of tier 1 or 2 covers. The server refuses to turn it on unless your own address is covered." },
  device_approval: { group: "access", type: "bool", dflt: false, label: "Only approved devices may use the console", danger: true, confirm: "Change which devices can use the console?",
    description: "When on, signing in to the admin host from a browser that has not been approved in Devices is refused (tier 2 allowlist addresses skip this). The server refuses to turn it on unless the browser you are using is approved." },
  staff_mfa_required: { group: "access", type: "bool", dflt: false, label: "Staff need a passkey or authenticator app", confirm: "Change the second-factor rule for staff?",
    description: "When on, staff without a passkey or authenticator app can't use the console, and their password sign-ins always ask for a second step. Per-person rules on a record override it." },
  autoblock_enabled: { group: "autoblock", type: "bool", dflt: true, label: "Auto-blacklist", description: "Off: nothing is blocked automatically. Entries already on the deny list stay." },
  autoblock_failed_logins: { group: "autoblock", type: "int", dflt: 25, min: 0, max: 1000, unit: "a day", label: "Failed sign-ins before blocking", description: "Wrong passwords and codes from one address in one UTC day. 0 turns this trigger off." },
  autoblock_accounts: { group: "autoblock", type: "int", dflt: 10, min: 0, max: 100, unit: "a day", label: "Different accounts tried before blocking", description: "Distinct email addresses one address signs in, signs up or resets with in a day. 0 turns this trigger off." },
  autoblock_probe_hits: { group: "autoblock", type: "int", dflt: 3, min: 0, max: 100, unit: "requests", label: "Scanner paths before blocking", description: "Requests on the admin host for paths like /.env, /wp-login.php or /.git. 0 turns this trigger off." },
  autoblock_hostile: { group: "autoblock", type: "bool", dflt: true, label: "Block hostile-rated addresses", description: "An address whose Security score reaches 80 (the hostile band)." },
  autoblock_minutes: { group: "autoblock", type: "int", dflt: 1440, min: 0, max: 525600, unit: "minutes", label: "How long an automatic block lasts", description: "0 means permanent until someone unblocks it." },
  alerts_enabled: { group: "alerts", type: "bool", dflt: true, label: "Email security alerts", description: "Off: alerts are still recorded in Security alerts, but not emailed." },
  alerts_throttle_minutes: { group: "alerts", type: "int", dflt: 10, min: 1, max: 1440, unit: "minutes", label: "Throttle", description: "At most one email per event and subject in this window. Repeats are folded into the first." },
  visitor_days: { group: "records", type: "int", dflt: 30, min: 7, max: 365, unit: "days", label: "Keep visitor records", description: "Per-address daily records shown under Security." },
  alert_days: { group: "records", type: "int", dflt: 365, min: 30, max: 3650, unit: "days", label: "Keep security alerts" },
  // Not shown in Settings: the country rule has its own page.
  country_mode: { hidden: true, type: "enum", values: ["off", "allow", "deny"], dflt: "off" },
  country_list: { hidden: true, type: "list", dflt: [] },
};

const cache = new WeakMap(); // per D1 binding: { settings, allow, deny, at }
const TTL = 30e3;
const slot = (env) => { let s = cache.get(env.DB); if (!s) cache.set(env.DB, (s = {})); return s; };
export const forget = (env, what) => { const s = slot(env); if (what) delete s[what]; else for (const k of Object.keys(s)) delete s[k]; };

function decode(key, raw) {
  const spec = SETTINGS[key];
  if (raw == null) return spec.dflt;
  if (spec.type === "bool") return raw === "1";
  if (spec.type === "int") return Number(raw);
  if (spec.type === "list") { try { return JSON.parse(raw); } catch { return spec.dflt; } }
  return raw;
}
const encode = (key, v) => (SETTINGS[key].type === "bool" ? (v ? "1" : "0") : SETTINGS[key].type === "list" ? JSON.stringify(v) : String(v));

export async function getSettings(env) {
  const s = slot(env);
  if (s.settings && Date.now() - s.settings.at < TTL) return s.settings.v;
  const { results } = await env.DB.prepare("SELECT key, value FROM console_settings").all();
  const raw = Object.fromEntries(results.map((r) => [r.key, r.value]));
  const v = Object.fromEntries(Object.keys(SETTINGS).map((k) => [k, decode(k, raw[k])]));
  s.settings = { at: Date.now(), v };
  return v;
}

/** Validate one value against its spec: { value } or { error }. */
export function checkSetting(key, v) {
  const spec = SETTINGS[key];
  if (!spec || spec.hidden) return { error: `There is no setting "${key}".` };
  if (spec.type === "bool") {
    if (typeof v !== "boolean" && v !== "1" && v !== "0" && v !== 1 && v !== 0) return { error: `${spec.label} is on or off.` };
    return { value: v === true || v === "1" || v === 1 };
  }
  if (spec.type === "int") {
    const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v;
    if (!Number.isInteger(n) || n < spec.min || n > spec.max) return { error: `${spec.label} is a whole number from ${spec.min} to ${spec.max}.` };
    return { value: n };
  }
  return { error: "Unsupported setting." };
}

export async function putSettings(env, values, by) {
  const now = Date.now();
  await env.DB.batch(Object.entries(values).map(([k, v]) => env.DB.prepare(
    "INSERT INTO console_settings (key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by"
  ).bind(k, encode(k, v), now, by ?? null)));
  forget(env, "settings");
}

/* ------------------------------------------------------------------ *
 * Allowlist and deny list
 * ------------------------------------------------------------------ */
export async function allowRows(env) {
  const s = slot(env);
  if (s.allow && Date.now() - s.allow.at < TTL) return s.allow.v;
  const v = (await env.DB.prepare("SELECT * FROM allowed_ips").all()).results;
  s.allow = { at: Date.now(), v };
  return v;
}
export async function denyRows(env) {
  const s = slot(env);
  if (s.deny && Date.now() - s.deny.at < TTL) return s.deny.v;
  const v = (await env.DB.prepare("SELECT * FROM denied_ips").all()).results;
  s.deny = { at: Date.now(), v };
  return v;
}
const live = (r, now) => !r.expires_at || r.expires_at > now;
/** The live allowlist entry with the highest tier covering ip (excluding one id), or null. */
export function allowEntryFor(rows, ip, { minTier = 1, exclude = null, now = Date.now() } = {}) {
  if (!ip) return null;
  let best = null;
  for (const r of rows) {
    if (r.id === exclude || !live(r, now) || r.tier < minTier || !matchesCidr(ip, r.ip_or_cidr)) continue;
    if (!best || r.tier > best.tier) best = r;
  }
  return best;
}
export function denyEntryFor(rows, ip, now = Date.now()) {
  if (!ip) return null;
  return rows.find((r) => live(r, now) && matchesCidr(ip, r.ip_or_cidr)) || null;
}

/* ------------------------------------------------------------------ *
 * Requests: who, from where
 * ------------------------------------------------------------------ */
export const clientIp = (req) => req.headers.get("cf-connecting-ip") || null;
export const countryOf = (req) => {
  const c = String(req.cf?.country || req.headers.get("cf-ipcountry") || "").toUpperCase();
  return /^[A-Z][A-Z0-9]$/.test(c) ? c : null;
};
// "XX" (unknown) and "T1" (Tor) are never a country the rule can match.
export const realCountry = (c) => (c && c !== "XX" && c !== "T1" ? c : null);

// Paths a scanner tries and a person never does.
const PROBE = /(?:^|\/)(?:\.env|\.git|\.svn|\.aws|\.ssh|\.ht|wp-|wordpress|xmlrpc|phpmyadmin|pma|cgi-bin|actuator|server-status|vendor\/phpunit|boaform|HNAP1|owa\/|\.DS_Store)|\.(?:php\d?|aspx?|jsp|cgi|sql|bak|old|swp|ini|config|yml)(?:$|\?)/i;
export const isProbe = (path) => PROBE.test(path);

// Routes that are a sign-in attempt (any host). 400/401 from them is a failed attempt.
export const SIGNIN_ROUTES = new Set(["/api/login", "/api/signup", "/api/verify", "/api/resend", "/api/forgot", "/api/reset",
  "/api/mfa/passkey", "/api/mfa/totp", "/api/mfa/email", "/api/passkey/login"]);

const HOSTING = /amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai|vultr|oracle|alibaba|tencent|contabo|leaseweb|m247|choopa|datacamp|scaleway|hosting|cloud|server|datacenter|data center|colo/i;
const SCRIPT_UA = /curl|wget|python|go-http|java\/|okhttp|libwww|httpclient|scrapy|nikto|sqlmap|nmap|masscan|zgrab|nuclei|headless/i;

/* ------------------------------------------------------------------ *
 * The gate (called first thing by the Worker)
 * ------------------------------------------------------------------ */
const refuse = (api, sentence, code) => (api
  ? new Response(JSON.stringify({ ok: false, code, error: sentence }), { status: 403, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } })
  : new Response(`${sentence}\n`, { status: 403, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } }));

/**
 * Returns a Response when the request is refused, else null. Admin host requests that
 * pass are recorded as visitors here; sign-in attempts are recorded by the Worker once
 * their outcome is known.
 */
export async function gate(req, env, url, { isAdmin, ctx }) {
  const write = req.method !== "GET" && req.method !== "HEAD";
  const apiPath = url.pathname.startsWith("/api/");
  if (!isAdmin && !(apiPath && write)) return null;
  const ip = clientIp(req);
  const later = (p) => (ctx?.waitUntil ? ctx.waitUntil(p.catch((e) => console.error("visitor record failed", e?.message))) : p.catch(() => {}));
  const signin = apiPath && write && SIGNIN_ROUTES.has(url.pathname);

  const denied = denyEntryFor(await denyRows(env), ip);
  if (denied) {
    if (isAdmin || signin) later(recordVisit(env, req, url, { isAdmin, decision: "block", refused: true }));
    return refuse(apiPath, "Requests from your network are blocked on this site. If you think this is a mistake, use the contact form on allplatesinallstates.com.", "blocked");
  }
  if (!isAdmin) return null;

  const s = await getSettings(env);
  const allow = allowEntryFor(await allowRows(env), ip);
  let why = null;
  if (s.admin_allowlist && !allow) why = ["This address can't reach the admin console.", "not_allowlisted"];
  const cc = realCountry(countryOf(req));
  if (!why && !allow && cc && s.country_mode !== "off" && s.country_list.length) {
    const listed = s.country_list.includes(cc);
    if ((s.country_mode === "allow" && !listed) || (s.country_mode === "deny" && listed)) why = [`The admin console can't be reached from ${cc}.`, "country"];
  }
  if (!why) {
    const dev = await deviceOf(req, env);
    if (dev?.status === "blocked") why = ["This browser is blocked from the admin console.", "device_blocked"];
  }
  // Allowed static files and the console's own reads are not worth a row each.
  // Sign-in attempts are recorded by the Worker once their outcome is known.
  const quiet = !why && (signin || QUIET.test(url.pathname) || (url.pathname.startsWith("/api/console") && !write));
  if (!quiet) later(recordVisit(env, req, url, { isAdmin: true, decision: why ? "block" : "allow", refused: !!why, probe: isProbe(url.pathname) }));
  return why ? refuse(apiPath, why[0], why[1]) : null;
}

const QUIET = /^\/(?:console\/[a-z]+\.(?:js|css)|favicon\.svg|sign-in\.(?:js|css)|passkey\.js|robots\.txt)$/;

/* ------------------------------------------------------------------ *
 * Visitors (per address per day) and the auto-blacklist
 * ------------------------------------------------------------------ */
const saturated = new Set(); // `${day}|${ip}` already at the cap in this isolate
const HIT_CAP = 1000;

/**
 * Record one request. opts: { isAdmin, decision, refused, probe, signin, failed, rateLimited, email, userId }.
 * One UPSERT, then the auto-blacklist checks the day's totals it returns.
 */
export async function recordVisit(env, req, url, o = {}) {
  const ip = clientIp(req);
  if (!ip) return;
  const now = Date.now();
  const day = new Date(now).toISOString().slice(0, 10);
  const k = `${day}|${ip}`;
  if (saturated.has(k) && !o.failed) return;
  if (saturated.size > 5000) saturated.clear();
  const cf = req.cf || {};
  const path = `${url.pathname}`.slice(0, 100);
  const acct = o.email ? `${(await hmac(env, `acct:${String(o.email).toLowerCase()}`)).slice(0, 8)},` : "";
  const row = await env.DB.prepare(
    `INSERT INTO visitors (day, ip, first_seen, last_seen, hits, refused, admin_hits, signin_attempts, signin_failures, rate_limited, probe_hits, accounts, paths, country, region, city, asn, as_org, ua, user_id, decision)
     VALUES (?1, ?2, ?3, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11 || char(10), ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
     ON CONFLICT(day, ip) DO UPDATE SET last_seen = ?3, hits = hits + 1, refused = refused + ?4, admin_hits = admin_hits + ?5,
       signin_attempts = signin_attempts + ?6, signin_failures = signin_failures + ?7, rate_limited = rate_limited + ?8, probe_hits = probe_hits + ?9,
       accounts = CASE WHEN ?10 = '' OR instr(accounts, ?10) > 0 OR length(accounts) > 450 THEN accounts ELSE accounts || ?10 END,
       paths = CASE WHEN instr(paths, ?11 || char(10)) > 0 OR length(paths) > 1500 THEN paths ELSE paths || ?11 || char(10) END,
       country = coalesce(?12, country), region = coalesce(?13, region), city = coalesce(?14, city), asn = coalesce(?15, asn), as_org = coalesce(?16, as_org),
       ua = coalesce(?17, ua), user_id = coalesce(?18, user_id), decision = ?19
     RETURNING *`
  ).bind(day, ip, now, o.refused ? 1 : 0, o.isAdmin ? 1 : 0, o.signin ? 1 : 0, o.failed ? 1 : 0, o.rateLimited ? 1 : 0, o.probe ? 1 : 0, acct, path,
    countryOf(req), cf.region ? String(cf.region).slice(0, 60) : null, cf.city ? String(cf.city).slice(0, 60) : null, Number(cf.asn) || null,
    cf.asOrganization ? String(cf.asOrganization).slice(0, 120) : null, (req.headers.get("user-agent") || "").slice(0, 300) || null, o.userId ?? null, o.decision || "allow").first();
  if (!row) return;
  if (row.hits >= HIT_CAP) saturated.add(k);
  if (o.decision !== "block") await maybeAutoBlock(env, row);
}

/** The score (0–100) and the reasons behind it, from aggregated visitor counters. */
export function scoreVisitor(v) {
  const reasons = [];
  let s = 0;
  const accounts = (v.accounts || "").split(",").filter(Boolean).length;
  const paths = (v.paths || "").split("\n").filter(Boolean);
  if (v.probe_hits > 0) { s += Math.min(60, 25 * v.probe_hits); reasons.push(`Asked for ${v.probe_hits} scanner path${v.probe_hits === 1 ? "" : "s"} (${paths.filter(isProbe).slice(0, 2).join(", ") || "e.g. /.env"})`); }
  if (v.signin_failures >= 5) { s += Math.min(40, v.signin_failures * 2); reasons.push(`${v.signin_failures} failed sign-in attempts`); }
  if (accounts >= 3) { s += Math.min(30, accounts * 5); reasons.push(`Tried ${accounts} different accounts`); }
  if (v.rate_limited > 0) { s += 15; reasons.push(`Hit the rate limit ${v.rate_limited} time${v.rate_limited === 1 ? "" : "s"}`); }
  if (v.refused > 0) { s += 10; reasons.push(`${v.refused} request${v.refused === 1 ? " was" : "s were"} refused`); }
  if (v.country === "T1") { s += 30; reasons.push("Comes through Tor"); }
  else if (v.as_org && HOSTING.test(v.as_org)) { s += 15; reasons.push(`Comes from a hosting network (${v.as_org})`); }
  if (!v.ua) { s += 20; reasons.push("Sent no browser user agent"); }
  else if (SCRIPT_UA.test(v.ua)) { s += 15; reasons.push("The user agent looks like a script or scanner"); }
  s = Math.min(100, s);
  return { score: s, band: s >= 80 ? "hostile" : s >= 50 ? "suspicious" : s >= 20 ? "watch" : "quiet", reasons, accounts, paths,
    network: v.country === "T1" ? "tor" : v.as_org && HOSTING.test(v.as_org) ? "hosting" : undefined };
}

async function maybeAutoBlock(env, v) {
  const s = await getSettings(env);
  if (!s.autoblock_enabled) return;
  const sc = scoreVisitor(v);
  let trigger = null;
  if (s.autoblock_failed_logins && v.signin_failures >= s.autoblock_failed_logins) trigger = ["failed_logins", `${v.signin_failures} failed sign-ins today`];
  else if (s.autoblock_accounts && sc.accounts >= s.autoblock_accounts) trigger = ["multi_account", `${sc.accounts} different accounts tried today`];
  else if (s.autoblock_probe_hits && v.probe_hits >= s.autoblock_probe_hits) trigger = ["decoy", `${v.probe_hits} scanner paths on the admin host today`];
  else if (s.autoblock_hostile && sc.score >= 80) trigger = ["hostile_score", `Security score ${sc.score}`];
  if (!trigger) return;
  if (denyEntryFor(await denyRows(env), v.ip)) return;
  const evidence = [{ label: "Trigger", value: trigger[1] }, ...sc.reasons.map((r) => ({ label: "Signal", value: r })),
    { label: "Paths", value: sc.paths.slice(0, 8).join(" ") || "—" }, v.country ? { label: "Country", value: v.country } : null, v.as_org ? { label: "Network", value: v.as_org } : null].filter(Boolean);
  // Never cut off an allowlisted address or the owner / a super admin: alert instead.
  const allowed = allowEntryFor(await allowRows(env), v.ip, { minTier: 0 });
  const top = await env.DB.prepare(
    `SELECT u.email FROM sessions x JOIN users u ON u.id = x.user_id JOIN roles r ON r.email = u.email
      WHERE x.ip = ? AND x.expires_at > ? AND r.role IN ('owner', 'superadmin') LIMIT 1`
  ).bind(v.ip, Date.now()).first();
  if (allowed || top) {
    await raiseAlert(env, { event: "autoblock_skipped", key: v.ip, ip: v.ip, ownerLockout: !!top,
      subject: `Not blocked automatically: ${v.ip}`,
      lines: [`${v.ip} tripped the auto-blacklist (${trigger[1]}), but it was not blocked because ${allowed ? `it is on the IP allowlist (${allowed.ip_or_cidr})` : "the owner or a super admin is signed in from it"}.`, "", ...evidence.map((e) => `${e.label}: ${e.value}`), "", "Look at it under Security in the admin console."] });
    return;
  }
  await autoBlock(env, v.ip, trigger, evidence);
}

export async function autoBlock(env, ip, trigger, evidence) {
  const s = await getSettings(env);
  const now = Date.now();
  const ended = await env.DB.prepare("DELETE FROM sessions WHERE ip = ? AND user_id NOT IN (SELECT u.id FROM users u JOIN roles r ON r.email = u.email)").bind(ip).run();
  const row = await env.DB.prepare(
    "INSERT INTO denied_ips (ip_or_cidr, source, reason, trigger_kind, evidence, expires_at, created_at, sessions_killed) VALUES (?, 'auto', ?, ?, ?, ?, ?, ?) RETURNING id"
  ).bind(ip, `Blocked automatically: ${trigger[1]}`, trigger[0], JSON.stringify(evidence), s.autoblock_minutes ? now + s.autoblock_minutes * 60e3 : null, now, ended.meta?.changes ?? 0).first();
  forget(env, "deny");
  const auditId = await writeAudit(env, { action: "autoblock", target_type: "ip", target_id: ip, reason: `${ip} blocked automatically: ${trigger[1]}`, ip_addr: ip, created_at: now });
  await raiseAlert(env, { event: "autoblock", key: ip, ip, auditId, subject: `Blocked automatically: ${ip}`,
    lines: [`${ip} was put on the deny list automatically (${trigger[1]}).`, s.autoblock_minutes ? `The block lasts ${s.autoblock_minutes} minutes.` : "The block is permanent until someone lifts it.", "", ...evidence.map((e) => `${e.label}: ${e.value}`), "", "Unblock it from Deny list in the admin console if it was a mistake."] });
  return row?.id;
}

/* ------------------------------------------------------------------ *
 * Admin devices
 * ------------------------------------------------------------------ */
export const DEVICE_COOKIE = "__Host-apas_device";
export async function deviceIdOf(req) {
  const t = getCookie(req, DEVICE_COOKIE);
  return t && /^[A-Za-z0-9_-]{20,64}$/.test(t) ? (await sha256(`device:${t}`)).slice(0, 22) : null;
}
export async function deviceOf(req, env) {
  const id = await deviceIdOf(req);
  return id ? env.DB.prepare("SELECT * FROM admin_devices WHERE id = ?").bind(id).first() : null;
}
/** A Set-Cookie value for a new device cookie, or null when the browser already has one. */
export function newDeviceCookie(req) {
  if (getCookie(req, DEVICE_COOKIE)) return null;
  return `${DEVICE_COOKIE}=${b64u(crypto.getRandomValues(new Uint8Array(24)))}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${400 * 86400}`;
}
export function uaParts(ua = "") {
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : null;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : null;
  return { browser, os };
}
/** Note a signed-in browser on the admin host. New ones start pending. Returns the row. */
export async function touchDevice(req, env, userId, { signIn = false } = {}) {
  const id = await deviceIdOf(req);
  if (!id) return null;
  const now = Date.now();
  const cur = await env.DB.prepare("SELECT * FROM admin_devices WHERE id = ?").bind(id).first();
  if (cur && !signIn && now - cur.last_seen < 3600e3 && cur.user_id === userId) return cur;
  const { browser, os } = uaParts(req.headers.get("user-agent") || "");
  const cf = req.cf || {};
  await env.DB.prepare(
    `INSERT INTO admin_devices (id, user_id, label, status, browser, os, ip, country, city, first_seen, last_seen, sign_ins)
     VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)
     ON CONFLICT(id) DO UPDATE SET user_id = ?2, browser = ?4, os = ?5, ip = ?6, country = ?7, city = ?8, last_seen = ?9, sign_ins = sign_ins + ?10`
  ).bind(id, userId, [browser, os].filter(Boolean).join(" on ") || "Browser", browser, os, clientIp(req), countryOf(req), cf.city ? String(cf.city).slice(0, 60) : null, now, signIn ? 1 : 0).run();
  return env.DB.prepare("SELECT * FROM admin_devices WHERE id = ?").bind(id).first();
}
/** Whether this browser (or a tier-2 network) may use the console while device approval is on. */
export async function deviceAllowed(req, env, dev) {
  if (dev?.status === "approved") return true;
  return !!allowEntryFor(await allowRows(env), clientIp(req), { minTier: 2 });
}

/* ------------------------------------------------------------------ *
 * Security alerts
 * ------------------------------------------------------------------ */
export async function alertRecipients(env) {
  const { results } = await env.DB.prepare(
    "SELECT r.email FROM roles r JOIN users u ON u.email = r.email AND u.verified_at IS NOT NULL WHERE r.role IN ('owner', 'superadmin') ORDER BY r.role = 'owner' DESC, r.email"
  ).all();
  return results.map((r) => r.email);
}

/**
 * Record an alert and email it (unless alerts are off or it is throttled).
 * a: { event, key, subject, lines[], ip, actorId, actorLabel, auditId, ownerLockout, force }
 * Returns { id, status, to, error }.
 */
export async function raiseAlert(env, a) {
  const s = await getSettings(env);
  const now = Date.now();
  const key = `${a.event}:${a.key ?? ""}`.slice(0, 200);
  const subject = `[All Plates security] ${a.subject}`.slice(0, 200);
  const insert = (status, to, error) => env.DB.prepare(
    "INSERT INTO security_alerts (created_at, event, subject, to_addr, status, error, dedupe_key, ip, actor_id, actor_label, audit_id, owner_lockout) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id"
  ).bind(now, a.event, subject, to, status, error, key, a.ip ?? null, a.actorId ?? null, a.actorLabel ?? null, a.auditId ?? null, a.ownerLockout ? 1 : 0).first();
  if (!a.force) {
    const prior = await env.DB.prepare("SELECT id FROM security_alerts WHERE dedupe_key = ? AND status = 'sent' AND created_at > ? ORDER BY id DESC LIMIT 1")
      .bind(key, now - s.alerts_throttle_minutes * 60e3).first();
    if (prior) {
      await env.DB.prepare("UPDATE security_alerts SET suppressed = suppressed + 1 WHERE id = ?").bind(prior.id).run();
      const r = await insert("throttled", null, null);
      return { id: r.id, status: "throttled" };
    }
    if (!s.alerts_enabled) return { id: (await insert("suppressed", null, null)).id, status: "suppressed" };
  }
  const to = await alertRecipients(env);
  if (!env.EMAIL) return { id: (await insert("failed", to.join(", ") || null, "No email binding (EMAIL) on this Worker.")).id, status: "failed", error: "No email binding." };
  if (!to.length) return { id: (await insert("failed", null, "No owner or super admin has a confirmed account.")).id, status: "failed", error: "No recipients." };
  const text = [...(a.lines || []), "", `— ${new Date(now).toISOString().replace("T", " ").slice(0, 16)} UTC`, "admin.allplatesinallstates.com"].join("\n");
  let failed = 0;
  for (const addr of to) if (!(await sendMail(env, { to: addr, subject, text, html: `<pre style="font:14px/1.5 system-ui,sans-serif;white-space:pre-wrap">${escHtml(text)}</pre>` }))) failed++;
  const status = failed ? "failed" : "sent";
  const err = failed ? `${failed} of ${to.length} email${to.length === 1 ? "" : "s"} could not be sent.` : null;
  const r = await insert(status, to.join(", "), err);
  return { id: r.id, status, to: to.join(", "), error: err };
}

/* ------------------------------------------------------------------ *
 * Daily clean-up (the Worker's cron)
 * ------------------------------------------------------------------ */
export async function pruneSecurity(env) {
  const s = await getSettings(env);
  const now = Date.now();
  const cutoff = new Date(now - s.visitor_days * DAY).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM visitors WHERE day < ?").bind(cutoff),
    env.DB.prepare("DELETE FROM security_alerts WHERE created_at < ?").bind(now - s.alert_days * DAY),
    env.DB.prepare("DELETE FROM denied_ips WHERE expires_at IS NOT NULL AND expires_at < ?").bind(now - 30 * DAY),
    env.DB.prepare("DELETE FROM admin_devices WHERE status = 'pending' AND last_seen < ?").bind(now - 90 * DAY),
  ]);
  await seal(env, 20000);
}
