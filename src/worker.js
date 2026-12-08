// allplatesinallstates.com: serves the app (./public) and its accounts API (/api/*).
import { merge, normalize } from "../public/js/merge.js";
import { APP_VERSION } from "../public/js/version.js";
import { community, profile, refreshProfile } from "./community.js";
import { handleConsole } from "./console_api.js";
import { applyInvites, inviteInfo } from "./invites.js";
import {
  COOKIE, session, withSession, limit, tooMany, ip, hashPassword, verifyPassword, dummyRow,
  sha256, hmac, randomCode, timingSafeEq, getCookie, body, json,
} from "./lib.js";

const CODE_MS = 15 * 60 * 1000;
const CODE_TRIES = 5;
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

    if (url.pathname.startsWith("/api/")) {
      let res;
      try {
        if (url.pathname.startsWith("/api/console")) {
          res = isAdmin ? await handleConsole(req, env, url) : json({ ok: false, error: "Not found." }, 404);
        } else if (isAdmin && !ADMIN_API.has(url.pathname)) {
          res = json({ ok: false, error: "Not found." }, 404);
        } else {
          res = await api(req, env, url, ctx);
        }
      } catch (e) {
        console.error("api error", e?.stack || e);
        res = json({ ok: false, error: "Something went wrong. Please try again." }, 500);
      }
      res.headers.set("Cache-Control", "no-store");
      return secure(res, env);
    }

    // The admin host: the Console kit (public/_admin/console, served under /console/),
    // its shell at /, a staff sign-in page, and the console's sign-out. Nothing of the site.
    if (isAdmin) return adminHost(req, env, url);
    if (url.pathname.startsWith("/_admin")) return secure(new Response("Not found", { status: 404 }), env);

    const res = await env.ASSETS.fetch(req);
    return secure(new Response(res.body, res), env);
  },

  // Daily cleanup of expired rows.
  async scheduled(_ev, env) {
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
      env.DB.prepare("DELETE FROM codes WHERE expires_at < ?").bind(now),
      env.DB.prepare("DELETE FROM rate_limits WHERE window_end < ?").bind(now),
      // Unconfirmed sign-ups older than 7 days.
      env.DB.prepare("DELETE FROM users WHERE verified_at IS NULL AND created_at < ?").bind(now - 7 * 864e5),
    ]);
  },
};

// API routes the admin host answers besides /api/console: signing in and out.
const ADMIN_API = new Set(["/api/me", "/api/login", "/api/verify", "/api/resend", "/api/logout", "/api/forgot", "/api/reset"]);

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
  const files = { "/sign-in": "/_admin/sign-in.html", "/sign-in.js": "/_admin/sign-in.js", "/sign-in.css": "/_admin/sign-in.css", "/favicon.svg": "/_admin/favicon.svg" };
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
  const { email: raw, password } = await body(req);
  const email = cleanEmail(raw);
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ ok: false, error: "Enter a valid email address." }, 400);
  const pwErr = checkPassword(password);
  if (pwErr) return json({ ok: false, error: pwErr }, 400);
  if (!(await limit(env, "signup-ip", ip(req), 10, 3600))) return tooMany();

  const existing = await env.DB.prepare("SELECT id, verified_at FROM users WHERE email = ?").bind(email).first();
  if (existing?.verified_at) return json({ ok: false, error: "An account with that email already exists. Sign in instead.", code: "exists" }, 409);

  const pw = await hashPassword(password);
  let userId;
  if (existing) {
    // Unconfirmed sign-up being retried: take the new password.
    await env.DB.prepare("UPDATE users SET pw_alg=?, pw_iter=?, pw_salt=?, pw_hash=? WHERE id=?")
      .bind(pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, existing.id).run();
    userId = existing.id;
  } else {
    const r = await env.DB.prepare("INSERT INTO users (email, pw_alg, pw_iter, pw_salt, pw_hash, created_at) VALUES (?,?,?,?,?,?) RETURNING id")
      .bind(email, pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now()).first();
    userId = r.id;
  }
  const sent = await sendCode(env, userId, email, "verify");
  if (!sent.ok) return sent.res;
  return json({ ok: true, needsCode: true, email });
}

async function verify(req, env) {
  const { email: raw, code } = await body(req);
  const email = cleanEmail(raw);
  const user = await env.DB.prepare("SELECT id, email, verified_at, suspended_at FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  if (user.suspended_at) return json({ ok: false, error: "This account is suspended." }, 403);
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
  if (!user || !ok) return json({ ok: false, error: "Wrong email or password." }, 401);
  if (user.suspended_at) return json({ ok: false, error: "This account is suspended. Contact support if you think this is a mistake." }, 403);

  if (!user.verified_at) {
    const sent = await sendCode(env, user.id, email, "verify");
    if (!sent.ok) return sent.res;
    return json({ ok: true, needsCode: true, email });
  }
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
  const user = await env.DB.prepare("SELECT id, email, suspended_at FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  if (user.suspended_at) return json({ ok: false, error: "This account is suspended." }, 403);
  const check = await useCode(env, user.id, "reset", code);
  if (check) return check;
  const pw = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET pw_alg=?, pw_iter=?, pw_salt=?, pw_hash=?, verified_at=COALESCE(verified_at, ?) WHERE id=?")
      .bind(pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now(), user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id), // sign out everywhere
  ]);
  await applyInvites(env, user);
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

/* ------------------------------------------------------------------ *
 * Email codes
 * ------------------------------------------------------------------ */
async function sendCode(env, userId, email, purpose) {
  if (!(await limit(env, "code-email", email, 5, 3600))) return { ok: false, res: tooMany() };
  const code = randomCode();
  await env.DB.prepare("INSERT INTO codes (user_id, purpose, code_hash, expires_at, tries) VALUES (?,?,?,?,0) ON CONFLICT(user_id, purpose) DO UPDATE SET code_hash=excluded.code_hash, expires_at=excluded.expires_at, tries=0")
    .bind(userId, purpose, await hmac(env, `${purpose}:${userId}:${code}`), Date.now() + CODE_MS).run();

  const what = purpose === "verify" ? "confirm your email" : "reset your password";
  const subject = purpose === "verify" ? `${code} is your All Plates confirmation code` : `${code} is your All Plates password reset code`;
  const text = `Your code to ${what} is ${code}\n\nIt expires in 15 minutes. If you didn't ask for this, you can ignore this email.\n\nAll Plates in All States\nhttps://${env.CANONICAL_HOST}/`;
  const html = `<div style="font-family:system-ui,sans-serif;max-width:480px;margin:auto;padding:24px;color:#14181d">
<div style="display:inline-block;background:#0e6b4b;color:#fff;border:2px solid #fff;box-shadow:0 0 0 2px #0e6b4b;border-radius:6px;padding:2px 8px;font-weight:800">50×50</div>
<h2 style="margin:16px 0 8px">Your code to ${what}</h2>
<div style="font-size:36px;font-weight:800;letter-spacing:8px;background:#f3f0e6;border:2px solid #0e6b4b;border-radius:10px;padding:12px 16px;text-align:center">${code}</div>
<p style="color:#555">It expires in 15 minutes. If you didn't ask for this, you can ignore this email.</p>
<p style="color:#888;font-size:13px">All Plates in All States · <a href="https://${env.CANONICAL_HOST}/">${env.CANONICAL_HOST}</a></p></div>`;
  try {
    await env.EMAIL.send({
      from: { email: env.EMAIL_FROM, name: "All Plates in All States" },
      to: email,
      subject, text, html,
    });
  } catch (e) {
    console.error("email send failed", e?.code, e?.message);
    return { ok: false, res: json({ ok: false, error: "We couldn't send the email right now. Please try again in a few minutes." }, 502) };
  }
  return { ok: true };
}

async function useCode(env, userId, purpose, code) {
  const row = await env.DB.prepare("SELECT code_hash, expires_at, tries FROM codes WHERE user_id = ? AND purpose = ?").bind(userId, purpose).first();
  const bad = json({ ok: false, error: "That code isn't right." }, 400);
  if (!row) return bad;
  if (row.expires_at < Date.now() || row.tries >= CODE_TRIES) {
    await env.DB.prepare("DELETE FROM codes WHERE user_id = ? AND purpose = ?").bind(userId, purpose).run();
    return json({ ok: false, error: "That code has expired. Ask for a new one." }, 400);
  }
  const want = await hmac(env, `${purpose}:${userId}:${String(code || "").replace(/\D/g, "")}`);
  if (!timingSafeEq(want, row.code_hash)) {
    await env.DB.prepare("UPDATE codes SET tries = tries + 1 WHERE user_id = ? AND purpose = ?").bind(userId, purpose).run();
    return bad;
  }
  await env.DB.prepare("DELETE FROM codes WHERE user_id = ? AND purpose = ?").bind(userId, purpose).run();
  return null;
}
