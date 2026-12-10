// allplatesinallstates.com: serves the app (./public) and its accounts API (/api/*).
import { merge, normalize } from "../public/js/merge.js";
import { APP_VERSION } from "../public/js/version.js";
import { assetLinks, androidApkUrl } from "./android.js";
import { ANDROID_APK } from "../public/js/android-app.js";
import { handleModeration } from "./moderation.js";
import { handleChat, chatDeletes, CHAT_KEEP_MS } from "./chat.js";
import { community, profile, refreshProfile } from "./community.js";
import { handleConsole } from "./console_api.js";
import { applyInvites, inviteInfo } from "./invites.js";
import { sendCode, useCode } from "./codes.js";
import { handleMfa, mfaStart, methodsFor } from "./mfa.js";
import {
  COOKIE, session, withSession, limit, tooMany, ip, hashPassword, verifyPassword, dummyRow,
  sha256, getCookie, body, json, signInRefusal,
} from "./lib.js";
import {
  gate, recordVisit, SIGNIN_ROUTES, newDeviceCookie, touchDevice, deviceAllowed, getSettings, pruneSecurity, raiseAlert, clientIp,
} from "./security.js";

const MAX_DOC = 256 * 1024;

/* ------------------------------------------------------------------ *
 * Entry
 * ------------------------------------------------------------------ */
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const host = env.CANONICAL_HOST;
    const isAdmin = url.hostname === env.ADMIN_HOST || url.hostname === "admin.localhost";
    const isLocal = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "admin.localhost";

    // One address per site: www and any other host redirect to the apex over https.
    if (host && !isAdmin && url.hostname !== host && !isLocal) {
      url.hostname = host; url.protocol = "https:"; url.port = "";
      return Response.redirect(url.toString(), 301);
    }

    // The deny list (admin host and every API write), and on the admin host only the IP
    // allowlist, the country rule and blocked devices (src/security.js).
    let refused = null;
    try { refused = await gate(req, env, url, { isAdmin, ctx }); } catch (e) { console.error("gate error", e?.stack || e); }
    if (refused) return isAdmin ? withDevice(req, secure(refused, env)) : secure(refused, env);

    if (url.pathname.startsWith("/api/")) {
      let res;
      const signin = req.method === "POST" && SIGNIN_ROUTES.has(url.pathname);
      let tried = null;
      if (signin) { try { const b = await req.clone().json(); tried = typeof b?.email === "string" ? b.email.trim().toLowerCase().slice(0, 254) : null; } catch { /* not JSON */ } }
      try {
        if (url.pathname.startsWith("/api/console")) {
          res = isAdmin ? await handleConsole(req, env, url) : json({ ok: false, error: "Not found." }, 404);
        } else if (isAdmin && !ADMIN_API.has(url.pathname)) {
          res = json({ ok: false, error: "Not found." }, 404);
        } else {
          res = await api(req, env, url, ctx);
          if (isAdmin) res = await adminSignIn(req, env, res);
        }
      } catch (e) {
        console.error("api error", e?.stack || e);
        res = json({ ok: false, error: "Something went wrong. Please try again." }, 500);
      }
      if (signin) {
        const rec = recordVisit(env, req, url, { isAdmin, signin: true, failed: res.status === 400 || res.status === 401, rateLimited: res.status === 429, email: tried, decision: res.status === 403 ? "block" : "allow", refused: res.status === 403 })
          .catch((e) => console.error("visitor record failed", e?.message));
        if (ctx?.waitUntil) ctx.waitUntil(rec); else await rec;
      }
      res.headers.set("Cache-Control", "no-store");
      return isAdmin ? withDevice(req, secure(res, env)) : secure(res, env);
    }

    // The admin host: the Console kit (public/_admin/console, served under /console/),
    // its shell at /, a staff sign-in page, and the console's sign-out. Nothing of the site.
    if (isAdmin) return withDevice(req, await adminHost(req, env, url));
    if (url.pathname.startsWith("/_admin")) return secure(new Response("Not found", { status: 404 }), env);

    // The Android app: Digital Asset Links (proves this site owns the app, so it opens with
    // no URL bar) and a stable download link to the APK attached to this version's release.
    if (url.pathname === "/.well-known/assetlinks.json") {
      return secure(new Response(JSON.stringify(assetLinks, null, 2), { headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600", "Access-Control-Allow-Origin": "*" } }), env);
    }
    if (url.pathname === "/android") {
      const to = ANDROID_APK ? androidApkUrl(APP_VERSION) : "/#more";
      return secure(new Response(null, { status: 302, headers: { Location: to, "Cache-Control": "no-store" } }), env);
    }

    const res = await env.ASSETS.fetch(req);
    if ((res.headers.get("Content-Type") || "").includes("text/html")) return secure(noInjection(req, res), env);
    return secure(new Response(res.body, res), env);
  },

  // Daily cleanup of expired rows.
  async scheduled(_ev, env) {
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
      env.DB.prepare("DELETE FROM codes WHERE expires_at < ?").bind(now),
      env.DB.prepare("DELETE FROM rate_limits WHERE window_end < ?").bind(now),
      env.DB.prepare("DELETE FROM auth_challenges WHERE expires_at < ?").bind(now),
      // Privacy Policy: resolved reports and contact messages are kept for one year.
      env.DB.prepare("DELETE FROM reports WHERE resolved_at IS NOT NULL AND resolved_at < ?").bind(now - 365 * 864e5),
      env.DB.prepare("DELETE FROM contact_messages WHERE created_at < ?").bind(now - 365 * 864e5),
      // Chat messages after 30 days (a report keeps its own copy of a reported message);
      // ended private chats once their messages are gone, and old declined requests.
      env.DB.prepare("DELETE FROM chat_messages WHERE created_at < ?").bind(now - CHAT_KEEP_MS),
      env.DB.prepare("DELETE FROM dms WHERE (closed_at IS NOT NULL AND closed_at < ?1) OR (declined_at IS NOT NULL AND declined_at < ?2)").bind(now - CHAT_KEEP_MS, now - 30 * 864e5),
      // Unconfirmed sign-ups older than 7 days.
      env.DB.prepare("DELETE FROM users WHERE verified_at IS NULL AND created_at < ?").bind(now - 7 * 864e5),
    ]);
    // Visitor records, old alerts, lapsed deny entries; seal the audit chain.
    await pruneSecurity(env);
  },
};

// Every admin-host response gives a browser without one the device cookie (src/security.js).
function withDevice(req, res) {
  const c = newDeviceCookie(req);
  if (!c) return res;
  const out = new Response(res.body, res);
  out.headers.append("Set-Cookie", c);
  return out;
}

// A sign-in on the admin host that created a session: note the staff member's browser and,
// while device approval is on, refuse (and undo) the sign-in from a browser not approved yet.
async function adminSignIn(req, env, res) {
  const m = new RegExp(`${COOKIE}=([A-Za-z0-9_-]{20,})`).exec(res.headers.get("Set-Cookie") || "");
  if (!m) return res;
  const hash = await sha256(m[1]);
  const s = await env.DB.prepare("SELECT x.user_id, u.email FROM sessions x JOIN users u ON u.id = x.user_id JOIN roles r ON r.email = u.email WHERE x.token_hash = ?").bind(hash).first();
  if (!s) return res; // not staff: the console will say so
  const dev = await touchDevice(req, env, s.user_id, { signIn: true });
  if (!(await getSettings(env)).device_approval || (await deviceAllowed(req, env, dev))) return res;
  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(hash).run();
  if (dev) await raiseAlert(env, { event: "device_pending", key: dev.id, ip: clientIp(req), actorId: s.user_id, actorLabel: s.email,
    subject: `A browser is waiting for approval: ${s.email}`,
    lines: [`${s.email} signed in to the admin console from a browser that isn't approved (${dev.label || "browser"}, ${clientIp(req) || "unknown address"}).`, "The sign-in was refused. Approve the browser under Devices if it is theirs."] });
  const out = json({ ok: false, code: "device_pending", error: dev
    ? "This browser isn't approved for the admin console yet. Another administrator can approve it under Devices; then sign in again."
    : "Your browser didn't keep the console's device cookie. Reload this page and sign in again." }, 403);
  out.headers.append("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  return out;
}

// API routes the admin host answers besides /api/console: signing in and out.
const ADMIN_API = new Set(["/api/me", "/api/login", "/api/verify", "/api/resend", "/api/logout", "/api/forgot", "/api/reset",
  "/api/mfa/passkey/options", "/api/mfa/passkey", "/api/mfa/totp", "/api/mfa/email/send", "/api/mfa/email", "/api/passkey/options", "/api/passkey/login"]);

// The Console kit's policy: no inline script or style, no other hosts.
const CONSOLE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

async function adminHost(req, env, url) {
  const adminHeaders = (res, csp = CONSOLE_CSP) => {
    const out = secure(new Response(res.body, res), env);
    out.headers.set("Content-Security-Policy", csp);
    out.headers.set("X-Robots-Tag", "noindex, nofollow");
    out.headers.set("Cache-Control", "no-store, no-transform");
    out.headers.set("Referrer-Policy", "same-origin");
    return out;
  };
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (path === "/sign-out-console") return adminHeaders(await handleConsole(req, env, url));
  if (req.method !== "GET" && req.method !== "HEAD") return adminHeaders(json({ ok: false, error: "Not found." }, 404));
  if (path === "/robots.txt") return adminHeaders(new Response("User-agent: *\nDisallow: /\n", { headers: { "Content-Type": "text/plain" } }));
  if (path === "/") return adminHeaders(new Response(consoleShell(env), { headers: { "Content-Type": "text/html; charset=utf-8" } }));
  const files = { "/sign-in": "/_admin/sign-in.html", "/sign-in.js": "/_admin/sign-in.js", "/sign-in.css": "/_admin/sign-in.css", "/favicon.svg": "/_admin/favicon.svg", "/passkey.js": "/js/passkey.js" };
  let asset = files[path];
  if (!asset && /^\/console\/(console\.css|console\.js|export\.js)$/.test(path)) asset = `/_admin${path}`;
  if (!asset) return adminHeaders(new Response("Not found", { status: 404, headers: { "Content-Type": "text/plain" } }));
  const res = await env.ASSETS.fetch(new Request(new URL(asset, url), { method: "GET" }));
  return adminHeaders(res);
}

function consoleShell(env) {
  const site = `https://${env.CANONICAL_HOST}/`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>Admin · All Plates in All States</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/console/console.css">
<script src="/console/console.js" defer></script>
</head>
<body class="cx-page">
<div id="console-root" data-api-base="/api/console" data-brand="All Plates in All States" data-home-url="${site}" data-login-url="/sign-in" data-sign-out-url="/sign-in"></div>
<noscript><p>The admin console needs JavaScript.</p></noscript>
</body>
</html>`;
}

// Pages go out with no-transform so Cloudflare doesn't add anything to them (it would inject its
// Web Analytics beacon; the Privacy Policy promises no analytics). no-transform also stops
// Cloudflare compressing them, so we gzip pages here for clients that accept it (Cloudflare
// rewrites Accept-Encoding; the client's own value is in request.cf.clientAcceptEncoding).
function noInjection(req, res) {
  const headers = new Headers(res.headers);
  headers.set("Cache-Control", `${headers.get("Cache-Control") || "public, max-age=0, must-revalidate"}, no-transform`);
  const init = { status: res.status, statusText: res.statusText, headers };
  if (!res.body || headers.has("Content-Encoding") || !/\bgzip\b/i.test(req.cf?.clientAcceptEncoding ?? req.headers.get("Accept-Encoding") ?? "")) return new Response(res.body, init);
  headers.set("Content-Encoding", "gzip");
  headers.delete("Content-Length");
  headers.append("Vary", "Accept-Encoding");
  return new Response(res.body.pipeThrough(new CompressionStream("gzip")), { ...init, encodeBody: "manual" });
}

function secure(res, env) {
  const h = res.headers;
  const frames = env?.DEV_ALLOW_FRAMES === "1"; // local browser tests only; never set in production
  h.set("X-App-Version", APP_VERSION);
  h.set("X-Content-Type-Options", "nosniff");
  h.set("Referrer-Policy", "strict-origin-when-cross-origin");
  if (!frames) h.set("X-Frame-Options", "DENY");
  // Location (to follow which state you're in) and the microphone (voice logging) are allowed for our own pages only.
  h.set("Permissions-Policy", "camera=(), microphone=(self), geolocation=(self)");
  h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if ((h.get("Content-Type") || "").includes("text/html"))
    h.set("Content-Security-Policy", `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors ${frames ? "'self'" : "'none'"}; base-uri 'none'; form-action 'self'`);
  return res;
}

/* ------------------------------------------------------------------ *
 * API router
 * ------------------------------------------------------------------ */
async function api(req, env, url, ctx) {
  const route = `${req.method} ${url.pathname}`;

  // Writes must come from our own pages, as JSON (blocks cross-site form posts).
  if (req.method !== "GET" && req.method !== "HEAD") {
    const origin = req.headers.get("Origin");
    if (origin && new URL(origin).host !== url.host) return json({ ok: false, error: "Bad origin." }, 403);
    if (!(req.headers.get("Content-Type") || "").includes("application/json")) return json({ ok: false, error: "Expected JSON." }, 415);
  }

  const mfa = await handleMfa(req, env, url);
  if (mfa) return mfa;
  const mod = await handleModeration(req, env, url);
  if (mod) return mod;
  const chat = await handleChat(req, env, url);
  if (chat) return chat;

  switch (route) {
    case "GET /api/me": {
      const s = await session(req, env);
      return json({ ok: true, version: APP_VERSION, user: s ? { email: s.email } : null });
    }
    case "POST /api/signup": return signup(req, env);
    case "POST /api/verify": return verify(req, env);
    case "POST /api/resend": return resend(req, env);
    case "POST /api/login": return login(req, env);
    case "POST /api/logout": return logout(req, env);
    case "POST /api/forgot": return forgot(req, env);
    case "POST /api/reset": return reset(req, env);
    case "GET /api/progress":
    case "PUT /api/progress": return progress(req, env);
    case "POST /api/delete-account": return deleteAccount(req, env);
    case "GET /api/community": return community(req, env, url);
    case "GET /api/invite": return inviteInfo(req, env, url);
    case "GET /api/profile":
    case "PUT /api/profile": return profile(req, env);
  }
  return json({ ok: false, error: "Not found." }, 404);
}

/* ------------------------------------------------------------------ *
 * Accounts
 * ------------------------------------------------------------------ */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const cleanEmail = (e) => String(e || "").trim().toLowerCase();

function checkPassword(pw) {
  if (typeof pw !== "string" || pw.length < 8) return "Use a password of at least 8 characters.";
  if (pw.length > 200) return "That password is too long.";
  return null;
}

async function signup(req, env) {
  const { email: raw, password, age } = await body(req);
  const email = cleanEmail(raw);
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ ok: false, error: "Enter a valid email address." }, 400);
  // Accounts are for people 13 and older (Privacy Policy, "Children").
  if (age !== true) return json({ ok: false, error: "Accounts are for people 13 and older. Tick the box to confirm your age.", code: "age" }, 400);
  const pwErr = checkPassword(password);
  if (pwErr) return json({ ok: false, error: pwErr }, 400);
  if (!(await limit(env, "signup-ip", ip(req), 10, 3600))) return tooMany();

  const existing = await env.DB.prepare("SELECT id, verified_at FROM users WHERE email = ?").bind(email).first();
  if (existing?.verified_at) return json({ ok: false, error: "An account with that email already exists. Sign in instead.", code: "exists" }, 409);

  const pw = await hashPassword(password);
  let userId;
  if (existing) {
    // Unconfirmed sign-up being retried: take the new password.
    await env.DB.prepare("UPDATE users SET pw_alg=?, pw_iter=?, pw_salt=?, pw_hash=?, age_confirmed_at=? WHERE id=?")
      .bind(pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now(), existing.id).run();
    userId = existing.id;
  } else {
    const r = await env.DB.prepare("INSERT INTO users (email, pw_alg, pw_iter, pw_salt, pw_hash, created_at, age_confirmed_at) VALUES (?,?,?,?,?,?,?) RETURNING id")
      .bind(email, pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now(), Date.now()).first();
    userId = r.id;
  }
  const sent = await sendCode(env, userId, email, "verify");
  if (!sent.ok) return sent.res;
  return json({ ok: true, needsCode: true, email });
}

async function verify(req, env) {
  const { email: raw, code } = await body(req);
  const email = cleanEmail(raw);
  const user = await env.DB.prepare("SELECT id, email, verified_at, suspended_at, status_kind, locked_until FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  const refused = signInRefusal(user);
  if (refused) return refused;
  const check = await useCode(env, user.id, "verify", code);
  if (check) return check;
  if (!user.verified_at) await env.DB.prepare("UPDATE users SET verified_at = ? WHERE id = ?").bind(Date.now(), user.id).run();
  await applyInvites(env, user);
  return withSession(env, req, user, json({ ok: true, user: { email: user.email } }));
}

async function resend(req, env) {
  const email = cleanEmail((await body(req)).email);
  const user = await env.DB.prepare("SELECT id, verified_at FROM users WHERE email = ?").bind(email).first();
  if (user && !user.verified_at) {
    const sent = await sendCode(env, user.id, email, "verify");
    if (!sent.ok) return sent.res;
  }
  return json({ ok: true });
}

async function login(req, env) {
  const { email: raw, password } = await body(req);
  const email = cleanEmail(raw);
  if (!(await limit(env, "login-ip", ip(req), 30, 900))) return tooMany();
  if (!(await limit(env, "login-email", email, 10, 900))) return tooMany();

  const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  const ok = await verifyPassword(String(password || ""), user || (await dummyRow()));
  if (user && !ok) await env.DB.prepare("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?").bind(user.id).run();
  if (!user || !ok) return json({ ok: false, error: "Wrong email or password." }, 401);
  const refused = signInRefusal(user);
  if (refused) return refused;

  if (!user.verified_at) {
    const sent = await sendCode(env, user.id, email, "verify");
    if (!sent.ok) return sent.res;
    return json({ ok: true, needsCode: true, email });
  }
  // A passkey or authenticator app on the account: ask for it before signing in.
  const second = await mfaStart(env, user);
  if (second) return json({ ok: true, mfa: second });
  await applyInvites(env, user);
  return withSession(env, req, user, json({ ok: true, user: { email: user.email } }));
}

async function logout(req, env) {
  const token = getCookie(req, COOKIE);
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
  const res = json({ ok: true });
  res.headers.append("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  return res;
}

async function forgot(req, env) {
  const email = cleanEmail((await body(req)).email);
  if (!(await limit(env, "forgot-ip", ip(req), 10, 3600))) return tooMany();
  const user = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (user) {
    const sent = await sendCode(env, user.id, email, "reset");
    if (!sent.ok && sent.res.status !== 429) return sent.res;
  }
  // Same answer whether or not the account exists.
  return json({ ok: true });
}

async function reset(req, env) {
  const { email: raw, code, password } = await body(req);
  const email = cleanEmail(raw);
  const pwErr = checkPassword(password);
  if (pwErr) return json({ ok: false, error: pwErr }, 400);
  const user = await env.DB.prepare("SELECT id, email, suspended_at, status_kind, locked_until FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  const refused = signInRefusal(user);
  if (refused) return refused;
  const check = await useCode(env, user.id, "reset", code);
  if (check) return check;
  const pw = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET pw_alg=?, pw_iter=?, pw_salt=?, pw_hash=?, verified_at=COALESCE(verified_at, ?) WHERE id=?")
      .bind(pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now(), user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id), // sign out everywhere
  ]);
  await applyInvites(env, user);
  // With a passkey or authenticator app, a reset doesn't skip the second step: sign in again.
  const full = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
  if ((await methodsFor(env, full)).length) return json({ ok: true, signIn: true });
  return withSession(env, req, user, json({ ok: true, user: { email: user.email } }));
}

async function deleteAccount(req, env) {
  const s = await session(req, env);
  if (!s) return json({ ok: false, error: "Sign in first." }, 401);
  const { password } = await body(req);
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(s.user_id).first();
  if (!(await verifyPassword(String(password || ""), user))) return json({ ok: false, error: "Wrong password." }, 401);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM progress WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM profiles WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM codes WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM passkeys WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM auth_challenges WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM blocks WHERE user_id = ?1 OR blocked_id = ?1").bind(user.id),
    env.DB.prepare("DELETE FROM reports WHERE target_id = ?").bind(user.id),
    env.DB.prepare("UPDATE reports SET reporter_id = NULL WHERE reporter_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM contact_messages WHERE user_id = ?").bind(user.id),
    ...chatDeletes(env, user.id),
    // Privacy Policy: the staff log keeps no email of a deleted account.
    env.DB.prepare("UPDATE admin_audit SET actor_email = '[deleted account]' WHERE actor_email = ?").bind(user.email),
    env.DB.prepare("UPDATE admin_audit SET reason = replace(reason, ?1, '[deleted account]') WHERE instr(reason, ?1) > 0").bind(user.email),
    env.DB.prepare("DELETE FROM invitations WHERE email = ?").bind(user.email),
    env.DB.prepare("DELETE FROM allowed_ips WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM admin_devices WHERE user_id = ?").bind(user.id),
    env.DB.prepare("UPDATE security_alerts SET actor_label = '[deleted account]', actor_id = NULL WHERE actor_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
  ]);
  const res = json({ ok: true });
  res.headers.append("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  return res;
}

/* ------------------------------------------------------------------ *
 * Progress sync
 * ------------------------------------------------------------------ */
async function progress(req, env) {
  const s = await session(req, env);
  if (!s) return json({ ok: false, error: "Sign in to sync." }, 401);
  const row = await env.DB.prepare("SELECT doc FROM progress WHERE user_id = ?").bind(s.user_id).first();
  const stored = row ? normalize(JSON.parse(row.doc)) : null;

  if (req.method === "GET") return json({ ok: true, doc: stored || normalize({}) });

  const text = await req.text();
  if (text.length > MAX_DOC) return json({ ok: false, error: "Too large." }, 413);
  let incoming;
  let tz;
  try { ({ doc: incoming, tz } = JSON.parse(text)); } catch { return json({ ok: false, error: "Bad JSON." }, 400); }
  const merged = stored ? merge(stored, incoming) : normalize(incoming);
  const out = JSON.stringify(merged);
  if (out.length > MAX_DOC) return json({ ok: false, error: "Too large." }, 413);
  await env.DB.prepare("INSERT INTO progress (user_id, doc, updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET doc=excluded.doc, updated_at=excluded.updated_at")
    .bind(s.user_id, out, Date.now()).run();
  await refreshProfile(env, s.user_id, merged, tz);
  return json({ ok: true, doc: merged });
}

