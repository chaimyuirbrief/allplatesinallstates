// Shared helpers for the Worker modules (sessions, rate limits, crypto, JSON).
// Kept out of worker.js: Workers treats every named export of the main module as an entry point.
export const COOKIE = "__Host-apas_session";
export const SESSION_MS = 400 * 24 * 3600 * 1000;      // ~13 months, renewed on use
const PBKDF2_ITERATIONS = 100000;               // the most Workers' Web Crypto accepts
const enc = new TextEncoder();

/* ------------------------------------------------------------------ *
 * Sessions
 * ------------------------------------------------------------------ */
export async function session(req, env) {
  const token = getCookie(req, COOKIE);
  if (!token) return null;
  const h = await sha256(token);
  const now = Date.now();
  const s = await env.DB.prepare(
    "SELECT s.user_id, s.last_seen, s.token_hash, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.suspended_at IS NULL"
  ).bind(h, now).first();
  if (!s) return null;
  if (now - s.last_seen > 3600e3)
    await env.DB.prepare("UPDATE sessions SET last_seen = ?, expires_at = ? WHERE token_hash = ?").bind(now, now + SESSION_MS, h).run();
  return s;
}

export async function withSession(env, req, user, res) {
  const token = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  const cc = String(req.cf?.country || req.headers.get("cf-ipcountry") || "").toUpperCase();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, device, created_at, last_seen, expires_at, ip, country) VALUES (?,?,?,?,?,?,?,?)")
      .bind(await sha256(token), user.id, device(req), now, now, now + SESSION_MS, req.headers.get("CF-Connecting-IP") || null, /^[A-Z][A-Z0-9]$/.test(cc) ? cc : null),
    env.DB.prepare("UPDATE users SET failed_logins = 0 WHERE id = ? AND failed_logins > 0").bind(user.id),
  ]);
  res.headers.append("Set-Cookie", `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_MS / 1000}`);
  return res;
}

/**
 * Why this account can't sign in right now (a JSON 403), or null. Suspended and
 * closed (disabled) accounts, and accounts staff have locked, are refused.
 */
export function signInRefusal(user, now = Date.now()) {
  if (user.suspended_at) return json({ ok: false, error: user.status_kind === "disabled"
    ? "This account has been closed. Contact support if you think this is a mistake."
    : "This account is suspended. Contact support if you think this is a mistake." }, 403);
  if (user.locked_until && user.locked_until > now) return json({ ok: false, code: "locked", error: "This account is locked for now. Try again later, or contact support." }, 403);
  return null;
}

export function device(req) {
  const ua = req.headers.get("User-Agent") || "";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "Other";
  const br = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  return `${br} on ${os}`;
}

/* ------------------------------------------------------------------ *
 * Rate limits (fixed window, in D1)
 * ------------------------------------------------------------------ */
export async function limit(env, scope, who, max, seconds) {
  const k = await hmac(env, `rl:${scope}:${who}`);
  const now = Date.now();
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits (k, n, window_end) VALUES (?, 1, ?) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN window_end < ? THEN 1 ELSE n + 1 END, window_end = CASE WHEN window_end < ? THEN excluded.window_end ELSE window_end END RETURNING n"
  ).bind(k, now + seconds * 1000, now, now).first();
  return row.n <= max;
}
export const tooMany = () => json({ ok: false, error: "Too many tries. Please wait a bit and try again." }, 429);
export const ip = (req) => req.headers.get("CF-Connecting-IP") || "unknown";

/* ------------------------------------------------------------------ *
 * Crypto + helpers
 * ------------------------------------------------------------------ */
export function b64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const fromB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export function randomCode() {
  const lim = 4294967296 - (4294967296 % 1000000);
  for (;;) {
    const [n] = crypto.getRandomValues(new Uint32Array(1));
    if (n < lim) return String(n % 1000000).padStart(6, "0");
  }
}
export function timingSafeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function pbkdf2(pw, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}
export async function hashPassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { pw_alg: "pbkdf2-sha256", pw_iter: PBKDF2_ITERATIONS, pw_salt: b64u(salt), pw_hash: b64u(await pbkdf2(pw, salt, PBKDF2_ITERATIONS)) };
}
export async function verifyPassword(pw, row) {
  if (!row || row.pw_alg !== "pbkdf2-sha256") return false;
  return timingSafeEq(b64u(await pbkdf2(pw, fromB64u(row.pw_salt), row.pw_iter)), row.pw_hash);
}
let dummy;
export const dummyRow = () => (dummy ??= hashPassword("not-anyones-password"));

export async function sha256(t) { return b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(t)))); }
export async function hmac(env, t) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ACCOUNTS_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(t))));
}

export function getCookie(req, name) {
  for (const part of (req.headers.get("Cookie") || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
export async function body(req) {
  const t = await req.text();
  if (t.length > 32768) return {};
  try { const o = JSON.parse(t); return o && typeof o === "object" ? o : {}; } catch { return {}; }
}
export function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
}

/* ------------------------------------------------------------------ *
 * Email (Cloudflare Email Sending)
 * ------------------------------------------------------------------ */
export async function sendMail(env, { to, subject, text, html }) {
  try {
    await env.EMAIL.send({ from: { email: env.EMAIL_FROM, name: "All Plates in All States" }, to, subject, text, html });
    return true;
  } catch (e) {
    console.error("email send failed", e?.code, e?.message);
    return false;
  }
}
export const escHtml = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
