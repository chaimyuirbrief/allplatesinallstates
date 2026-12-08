// allplatesinallstates.com: serves the app (./public) and its accounts API (/api/*).
import { merge, normalize } from "../public/js/merge.js";
import { APP_VERSION } from "../public/js/version.js";

const COOKIE = "__Host-apas_session";
const SESSION_MS = 400 * 24 * 3600 * 1000;      // ~13 months, renewed on use
const CODE_MS = 15 * 60 * 1000;
const CODE_TRIES = 5;
const MAX_DOC = 256 * 1024;
const PBKDF2_ITERATIONS = 100000;               // the most Workers' Web Crypto accepts
const enc = new TextEncoder();

/* ------------------------------------------------------------------ *
 * Entry
 * ------------------------------------------------------------------ */
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const host = env.CANONICAL_HOST;

    // One address: www and any other host redirect to the apex over https.
    if (host && url.hostname !== host && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
      url.hostname = host; url.protocol = "https:"; url.port = "";
      return Response.redirect(url.toString(), 301);
    }

    if (url.pathname.startsWith("/api/")) {
      let res;
      try {
        res = await api(req, env, url, ctx);
      } catch (e) {
        console.error("api error", e?.stack || e);
        res = json({ ok: false, error: "Something went wrong. Please try again." }, 500);
      }
      res.headers.set("Cache-Control", "no-store");
      return secure(res, env);
    }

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

function secure(res, env) {
  const h = res.headers;
  const frames = env?.DEV_ALLOW_FRAMES === "1"; // local browser tests only; never set in production
  h.set("X-App-Version", APP_VERSION);
  h.set("X-Content-Type-Options", "nosniff");
  h.set("Referrer-Policy", "strict-origin-when-cross-origin");
  if (!frames) h.set("X-Frame-Options", "DENY");
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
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
  const user = await env.DB.prepare("SELECT id, email, verified_at FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  const check = await useCode(env, user.id, "verify", code);
  if (check) return check;
  if (!user.verified_at) await env.DB.prepare("UPDATE users SET verified_at = ? WHERE id = ?").bind(Date.now(), user.id).run();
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

  if (!user.verified_at) {
    const sent = await sendCode(env, user.id, email, "verify");
    if (!sent.ok) return sent.res;
    return json({ ok: true, needsCode: true, email });
  }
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
  const user = await env.DB.prepare("SELECT id, email FROM users WHERE email = ?").bind(email).first();
  if (!user) return json({ ok: false, error: "That code isn't right." }, 400);
  const check = await useCode(env, user.id, "reset", code);
  if (check) return check;
  const pw = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET pw_alg=?, pw_iter=?, pw_salt=?, pw_hash=?, verified_at=COALESCE(verified_at, ?) WHERE id=?")
      .bind(pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, Date.now(), user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id), // sign out everywhere
  ]);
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
  try { incoming = JSON.parse(text).doc; } catch { return json({ ok: false, error: "Bad JSON." }, 400); }
  const merged = stored ? merge(stored, incoming) : normalize(incoming);
  const out = JSON.stringify(merged);
  if (out.length > MAX_DOC) return json({ ok: false, error: "Too large." }, 413);
  await env.DB.prepare("INSERT INTO progress (user_id, doc, updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET doc=excluded.doc, updated_at=excluded.updated_at")
    .bind(s.user_id, out, Date.now()).run();
  return json({ ok: true, doc: merged });
}

/* ------------------------------------------------------------------ *
 * Sessions
 * ------------------------------------------------------------------ */
async function session(req, env) {
  const token = getCookie(req, COOKIE);
  if (!token) return null;
  const h = await sha256(token);
  const now = Date.now();
  const s = await env.DB.prepare(
    "SELECT s.user_id, s.last_seen, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(h, now).first();
  if (!s) return null;
  if (now - s.last_seen > 3600e3)
    await env.DB.prepare("UPDATE sessions SET last_seen = ?, expires_at = ? WHERE token_hash = ?").bind(now, now + SESSION_MS, h).run();
  return s;
}

async function withSession(env, req, user, res) {
  const token = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, device, created_at, last_seen, expires_at) VALUES (?,?,?,?,?,?)")
    .bind(await sha256(token), user.id, device(req), now, now, now + SESSION_MS).run();
  res.headers.append("Set-Cookie", `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_MS / 1000}`);
  return res;
}

function device(req) {
  const ua = req.headers.get("User-Agent") || "";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "Other";
  const br = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  return `${br} on ${os}`;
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

/* ------------------------------------------------------------------ *
 * Rate limits (fixed window, in D1)
 * ------------------------------------------------------------------ */
async function limit(env, scope, who, max, seconds) {
  const k = await hmac(env, `rl:${scope}:${who}`);
  const now = Date.now();
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits (k, n, window_end) VALUES (?, 1, ?) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN window_end < ? THEN 1 ELSE n + 1 END, window_end = CASE WHEN window_end < ? THEN excluded.window_end ELSE window_end END RETURNING n"
  ).bind(k, now + seconds * 1000, now, now).first();
  return row.n <= max;
}
const tooMany = () => json({ ok: false, error: "Too many tries. Please wait a bit and try again." }, 429);
const ip = (req) => req.headers.get("CF-Connecting-IP") || "unknown";

/* ------------------------------------------------------------------ *
 * Crypto + helpers
 * ------------------------------------------------------------------ */
function b64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const fromB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function randomCode() {
  const lim = 4294967296 - (4294967296 % 1000000);
  for (;;) {
    const [n] = crypto.getRandomValues(new Uint32Array(1));
    if (n < lim) return String(n % 1000000).padStart(6, "0");
  }
}
function timingSafeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function pbkdf2(pw, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}
async function hashPassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { pw_alg: "pbkdf2-sha256", pw_iter: PBKDF2_ITERATIONS, pw_salt: b64u(salt), pw_hash: b64u(await pbkdf2(pw, salt, PBKDF2_ITERATIONS)) };
}
async function verifyPassword(pw, row) {
  if (!row || row.pw_alg !== "pbkdf2-sha256") return false;
  return timingSafeEq(b64u(await pbkdf2(pw, fromB64u(row.pw_salt), row.pw_iter)), row.pw_hash);
}
let dummy;
const dummyRow = () => (dummy ??= hashPassword("not-anyones-password"));

async function sha256(t) { return b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(t)))); }
async function hmac(env, t) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ACCOUNTS_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(t))));
}

function getCookie(req, name) {
  for (const part of (req.headers.get("Cookie") || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
async function body(req) {
  const t = await req.text();
  if (t.length > 8192) return {};
  try { const o = JSON.parse(t); return o && typeof o === "object" ? o : {}; } catch { return {}; }
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
}
