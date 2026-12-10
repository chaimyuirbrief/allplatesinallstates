// Passkeys and authenticator-app codes (TOTP).
//
// Sign-in: password, then a second step if the account has a passkey or an
// authenticator app: passkey first, then the app's 6-digit code, with an email
// code as the fallback. A passkey also signs in on its own (no password): it is
// already two factors, the device and the face, fingerprint or PIN that unlocks it.
//
// The WebAuthn, TOTP and QR code are vendored unchanged from the owner's
// lakewoodpolicenj.org (src/vendor). Secrets for authenticator apps are stored
// encrypted (AES-GCM, key derived from ACCOUNTS_KEY).
import { json, body, session, withSession, limit, tooMany, ip, sha256, b64u, verifyPassword, signInRefusal } from "./lib.js";
import { getSettings } from "./security.js";
import { sendCode, useCode } from "./codes.js";
import { applyInvites } from "./invites.js";
import { newChallenge, verifyRegistration, verifyAssertion, decodeCbor, parseAuthenticatorData, base64urlToBytes } from "./vendor/webauthn.js";
import { aaguidString, providerName } from "./passkey-providers.js";
import { generateSecret, base32Encode, otpauthUri, verifyTotp, encryptSecret, decryptSecret } from "./vendor/totp.js";
import { qrSvg } from "./vendor/qr.js";

const TICKET_MS = 10 * 60 * 1000;     // time to finish the second step
const CEREMONY_MS = 5 * 60 * 1000;    // a passkey prompt
const TRIES = 5;
const NUDGE_SNOOZE = 14 * 864e5;
const MAX_PASSKEYS = 10;
const ISSUER = "All Plates in All States";

const token = () => b64u(crypto.getRandomValues(new Uint8Array(24)));

// The relying party is the apex domain, so a passkey made on the site also works on admin.
// Expected origin: always https://<this host> on the real hosts. Local dev (wrangler) rewrites
// the request URL and Origin header (the port is lost), so on localhost only, any
// http://localhost:<port> origin the browser signed is accepted.
function rp(url, env, cred) {
  const h = url.hostname;
  const local = h === "localhost" || h.endsWith(".localhost");
  return { rpId: local ? "localhost" : env.CANONICAL_HOST, origin: local ? localOrigin(cred) || url.origin : `https://${h}` };
}
function localOrigin(cred) {
  try {
    const t = atob(String(cred.response.clientDataJSON).replace(/-/g, "+").replace(/_/g, "/"));
    const o = JSON.parse(t).origin;
    return new URL(o).hostname === "localhost" ? o : null;
  } catch { return null; }
}

async function saveChallenge(env, kind, userId, challenge, ms) {
  const t = token();
  await env.DB.prepare("INSERT INTO auth_challenges (id, kind, user_id, challenge, tries, expires_at) VALUES (?,?,?,?,0,?)")
    .bind(await sha256(t), kind, userId, challenge, Date.now() + ms).run();
  return t;
}
async function loadChallenge(env, kind, t) {
  if (typeof t !== "string" || t.length < 20 || t.length > 64) return null;
  const row = await env.DB.prepare("SELECT * FROM auth_challenges WHERE id = ? AND kind = ?").bind(await sha256(t), kind).first();
  if (!row || row.expires_at < Date.now() || row.tries >= TRIES) return null;
  return row;
}
const dropChallenge = async (env, row) => env.DB.prepare("DELETE FROM auth_challenges WHERE id = ?").bind(row.id).run();
const failTry = async (env, row) => env.DB.prepare("UPDATE auth_challenges SET tries = tries + 1 WHERE id = ?").bind(row.id).run();

export async function methodsFor(env, user) {
  const pk = (await env.DB.prepare("SELECT count(*) AS n FROM passkeys WHERE user_id = ?").bind(user.id).first()).n;
  const m = [];
  if (pk) m.push("passkey");
  if (user.totp_secret) m.push("totp");
  return m;
}

// Whether this person must always pass a second step: their own rule (users.mfa_required,
// set in the console) or, when they have none, the site policy for staff.
export async function mfaRequired(env, user) {
  if (user.mfa_required != null) return { required: !!user.mfa_required, source: "person" };
  const staff = await env.DB.prepare("SELECT 1 FROM roles WHERE email = ?").bind(user.email).first();
  return { required: !!staff && (await getSettings(env)).staff_mfa_required, source: "policy" };
}

// Called by /api/login after the password checks out: a second step, or null for none.
// Email codes come last as the fallback, unless staff turned them off for someone who has
// a passkey or app. With a second step required and neither, the email code is the step.
export async function mfaStart(env, user) {
  const methods = await methodsFor(env, user);
  if (!methods.length) {
    if (!(await mfaRequired(env, user)).required) return null;
    methods.push("email");
  } else if (!user.email_otp_off) methods.push("email");
  const ticket = await saveChallenge(env, "mfa", user.id, null, TICKET_MS);
  return { ticket, methods };
}
// Email codes are refused as a second step only when they're off and something else exists.
async function emailOtpOff(env, userId) {
  const u = await env.DB.prepare("SELECT id, email_otp_off, totp_secret FROM users WHERE id = ?").bind(userId).first();
  return !!u?.email_otp_off && (await methodsFor(env, u)).length > 0;
}

async function finish(env, req, userId) {
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  if (!user || !user.verified_at) return json({ ok: false, error: "That account isn't available." }, 401);
  const refused = signInRefusal(user);
  if (refused) return refused;
  await applyInvites(env, user);
  return withSession(env, req, user, json({ ok: true, user: { email: user.email } }));
}

const credOf = (c) => (c && typeof c === "object" && c.response && typeof c.response === "object" ? c : null);

async function checkAssertion(env, url, req, cred, pk, challenge) {
  const { rpId, origin } = rp(url, env, cred);
  return verifyAssertion({
    credentialId: cred.rawId || cred.id, expectedCredentialId: pk.id,
    authenticatorData: cred.response.authenticatorData, clientDataJSON: cred.response.clientDataJSON, signature: cred.response.signature,
    publicKeyJwk: JSON.parse(pk.public_key), algorithm: pk.alg, expectedChallenge: challenge,
    expectedOrigin: origin, expectedRpId: rpId, storedSignCount: pk.sign_count,
  });
}

/* ------------------------------------------------------------------ */
export async function handleMfa(req, env, url) {
  const route = `${req.method} ${url.pathname}`;
  switch (route) {
    /* ---- second step of sign-in ---- */
    case "POST /api/mfa/passkey/options": {
      const b = await body(req);
      const t = await loadChallenge(env, "mfa", b.ticket);
      if (!t) return expired();
      const { results } = await env.DB.prepare("SELECT id FROM passkeys WHERE user_id = ?").bind(t.user_id).all();
      const challenge = newChallenge();
      await env.DB.prepare("UPDATE auth_challenges SET challenge = ? WHERE id = ?").bind(challenge, t.id).run();
      return json({ ok: true, options: { challenge, rpId: rp(url, env).rpId, timeout: 60000, userVerification: "required", allowCredentials: results.map((r) => ({ type: "public-key", id: r.id })) } });
    }
    case "POST /api/mfa/passkey": {
      const b = await body(req);
      const t = await loadChallenge(env, "mfa", b.ticket);
      if (!t || !t.challenge) return expired();
      const cred = credOf(b.credential);
      const pk = cred && (await env.DB.prepare("SELECT * FROM passkeys WHERE id = ? AND user_id = ?").bind(String(cred.id), t.user_id).first());
      if (!pk) { await failTry(env, t); return json({ ok: false, error: "That passkey isn't on this account." }, 400); }
      const v = await checkAssertion(env, url, req, cred, pk, t.challenge);
      if (!v.ok) { await failTry(env, t); console.warn("passkey assertion refused", v.reason); return json({ ok: false, error: "The passkey didn't check out. Try again." }, 400); }
      await env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").bind(v.signCount, Date.now(), pk.id).run();
      await dropChallenge(env, t);
      return finish(env, req, t.user_id);
    }
    case "POST /api/mfa/totp": {
      const b = await body(req);
      const t = await loadChallenge(env, "mfa", b.ticket);
      if (!t) return expired();
      const u = await env.DB.prepare("SELECT id, totp_secret, totp_last_counter FROM users WHERE id = ?").bind(t.user_id).first();
      const secret = u?.totp_secret && (await decryptSecret(u.totp_secret, env.ACCOUNTS_KEY));
      const counter = secret && (await verifyTotp(secret, String(b.code ?? ""), Math.floor(Date.now() / 1000), { lastCounter: u.totp_last_counter }));
      if (counter == null) { await failTry(env, t); return json({ ok: false, error: "That code isn't right. Use the newest code from your app." }, 400); }
      await env.DB.prepare("UPDATE users SET totp_last_counter = ? WHERE id = ?").bind(counter, u.id).run();
      await dropChallenge(env, t);
      return finish(env, req, t.user_id);
    }
    case "POST /api/mfa/email/send": {
      const b = await body(req);
      const t = await loadChallenge(env, "mfa", b.ticket);
      if (!t) return expired();
      if (await emailOtpOff(env, t.user_id)) return json({ ok: false, error: "Email codes are turned off for this account. Use your passkey or authenticator app." }, 400);
      const u = await env.DB.prepare("SELECT id, email FROM users WHERE id = ?").bind(t.user_id).first();
      const sent = await sendCode(env, u.id, u.email, "login");
      if (!sent.ok) return sent.res;
      return json({ ok: true, email: u.email });
    }
    case "POST /api/mfa/email": {
      const b = await body(req);
      const t = await loadChallenge(env, "mfa", b.ticket);
      if (!t) return expired();
      if (await emailOtpOff(env, t.user_id)) return json({ ok: false, error: "Email codes are turned off for this account. Use your passkey or authenticator app." }, 400);
      const bad = await useCode(env, t.user_id, "login", b.code);
      if (bad) return bad;
      await dropChallenge(env, t);
      return finish(env, req, t.user_id);
    }

    /* ---- sign in with a passkey alone ---- */
    case "POST /api/passkey/options": {
      if (!(await limit(env, "pk-ip", ip(req), 60, 900))) return tooMany();
      const challenge = newChallenge();
      const id = await saveChallenge(env, "pk-login", null, challenge, CEREMONY_MS);
      return json({ ok: true, id, options: { challenge, rpId: rp(url, env).rpId, timeout: 60000, userVerification: "required", allowCredentials: [] } });
    }
    case "POST /api/passkey/login": {
      const b = await body(req);
      const t = await loadChallenge(env, "pk-login", b.id);
      if (!t) return expired();
      await dropChallenge(env, t); // one assertion per challenge
      const cred = credOf(b.credential);
      const pk = cred && (await env.DB.prepare("SELECT * FROM passkeys WHERE id = ?").bind(String(cred.id)).first());
      if (!pk) return json({ ok: false, error: "This passkey isn't registered here. Sign in with your password, then add it under More → Security." }, 400);
      const v = await checkAssertion(env, url, req, cred, pk, t.challenge);
      if (!v.ok) { console.warn("passkey login refused", v.reason); return json({ ok: false, error: "The passkey didn't check out. Try again." }, 400); }
      await env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").bind(v.signCount, Date.now(), pk.id).run();
      return finish(env, req, pk.user_id);
    }
  }

  /* ---- your own security settings (signed in) ---- */
  if (!url.pathname.startsWith("/api/security")) return null;
  const s = await session(req, env);
  if (!s) return json({ ok: false, error: "Sign in first." }, 401);
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(s.user_id).first();

  switch (route) {
    case "GET /api/security": {
      const { results: rows } = await env.DB.prepare("SELECT id, label, aaguid, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(user.id).all();
      const results = rows.map(({ aaguid, ...k }) => ({ ...k, provider: providerName(aaguid) }));
      const protectedAcct = results.length > 0 || !!user.totp_secret;
      return json({
        ok: true, passkeys: results, totp: !!user.totp_secret, totp_created_at: user.totp_created_at || null,
        nudge: !protectedAcct && (user.security_nudge_at || 0) < Date.now(),
      });
    }
    case "POST /api/security/snooze": {
      await env.DB.prepare("UPDATE users SET security_nudge_at = ? WHERE id = ?").bind(Date.now() + NUDGE_SNOOZE, user.id).run();
      return json({ ok: true });
    }
    case "POST /api/security/passkey/options": {
      const { results } = await env.DB.prepare("SELECT id FROM passkeys WHERE user_id = ?").bind(user.id).all();
      if (results.length >= MAX_PASSKEYS) return json({ ok: false, error: `You have ${MAX_PASSKEYS} passkeys. Remove one first.` }, 400);
      const prof = await env.DB.prepare("SELECT handle FROM profiles WHERE user_id = ?").bind(user.id).first();
      const challenge = newChallenge();
      const id = await saveChallenge(env, "pk-reg", user.id, challenge, CEREMONY_MS);
      const handleBytes = new TextEncoder().encode(`apas-user-${user.id}`);
      return json({ ok: true, id, options: {
        challenge, rp: { id: rp(url, env).rpId, name: ISSUER },
        user: { id: b64u(handleBytes), name: user.email, displayName: prof?.handle || user.email },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
        excludeCredentials: results.map((r) => ({ type: "public-key", id: r.id })),
        attestation: "none", timeout: 120000,
      } });
    }
    case "POST /api/security/passkey": {
      const b = await body(req);
      const t = await loadChallenge(env, "pk-reg", b.id);
      if (!t || t.user_id !== user.id) return expired();
      await dropChallenge(env, t);
      const cred = credOf(b.credential);
      if (!cred) return json({ ok: false, error: "No passkey was made." }, 400);
      const { rpId, origin } = rp(url, env, cred);
      const v = await verifyRegistration({ attestationObject: cred.response.attestationObject, clientDataJSON: cred.response.clientDataJSON, expectedChallenge: t.challenge, expectedOrigin: origin, expectedRpId: rpId });
      if (!v.ok) { console.warn("passkey registration refused", v.reason); return json({ ok: false, error: "That passkey couldn't be saved. Try again." }, 400); }
      // Name it after the password manager that holds it (1Password, Windows Hello, Google
      // Password Manager…) when its AAGUID says so; otherwise after this device.
      const aaguid = aaguidOf(cred.response.attestationObject);
      const provider = providerName(aaguid);
      const label = cleanLabel(b.label) || provider || deviceLabel(req);
      const r = await env.DB.prepare("INSERT INTO passkeys (id, user_id, public_key, alg, sign_count, label, aaguid, created_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING")
        .bind(v.credentialId, user.id, JSON.stringify(v.publicKeyJwk), v.algorithm, v.signCount, label, aaguid, Date.now()).run();
      if (!r.meta?.changes) return json({ ok: false, error: "That passkey is already saved." }, 409);
      return json({ ok: true, label, provider });
    }
    case "POST /api/security/passkey/rename": {
      const b = await body(req);
      const label = cleanLabel(b.label);
      if (!label) return json({ ok: false, error: "Give it a name (up to 60 characters)." }, 400);
      const r = await env.DB.prepare("UPDATE passkeys SET label = ? WHERE id = ? AND user_id = ?").bind(label, String(b.id || ""), user.id).run();
      return r.meta?.changes ? json({ ok: true, label }) : json({ ok: false, error: "That passkey is gone." }, 404);
    }
    case "POST /api/security/passkey/remove": {
      const b = await body(req);
      if (!(await verifyPassword(String(b.password || ""), user))) return json({ ok: false, error: "Wrong password." }, 401);
      const r = await env.DB.prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ?").bind(String(b.id || ""), user.id).run();
      return r.meta?.changes ? json({ ok: true }) : json({ ok: false, error: "That passkey is already gone." }, 404);
    }
    case "POST /api/security/totp/start": {
      const secret = generateSecret();
      await env.DB.prepare("UPDATE users SET totp_pending = ? WHERE id = ?").bind(await encryptSecret(secret, env.ACCOUNTS_KEY), user.id).run();
      const uri = otpauthUri({ secret, account: user.email, issuer: ISSUER });
      return json({ ok: true, secret: base32Encode(secret), uri, qr_svg: qrSvg(uri, { size: 220 }) });
    }
    case "POST /api/security/totp/confirm": {
      const b = await body(req);
      if (!(await limit(env, "totp-confirm", String(user.id), 10, 900))) return tooMany();
      const secret = user.totp_pending && (await decryptSecret(user.totp_pending, env.ACCOUNTS_KEY));
      if (!secret) return json({ ok: false, error: "Start the setup again." }, 400);
      const counter = await verifyTotp(secret, String(b.code ?? ""), Math.floor(Date.now() / 1000));
      if (counter == null) return json({ ok: false, error: "That code isn't right. Check the app shows All Plates in All States, then try the newest code." }, 400);
      await env.DB.prepare("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_counter = ?, totp_created_at = ? WHERE id = ?").bind(counter, Date.now(), user.id).run();
      return json({ ok: true });
    }
    case "POST /api/security/totp/remove": {
      const b = await body(req);
      if (!(await verifyPassword(String(b.password || ""), user))) return json({ ok: false, error: "Wrong password." }, 401);
      await env.DB.prepare("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_counter = NULL, totp_created_at = NULL WHERE id = ?").bind(user.id).run();
      return json({ ok: true });
    }
  }
  return json({ ok: false, error: "Not found." }, 404);
}

const expired = () => json({ ok: false, error: "That took too long. Start signing in again.", code: "expired" }, 400);

// Labels are plain text: trimmed, single-line, no control characters.
const cleanLabel = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, 60);

function aaguidOf(attestationObject) {
  try {
    const att = decodeCbor(base64urlToBytes(attestationObject))?.value;
    const authData = att instanceof Map ? att.get("authData") : null;
    return aaguidString(parseAuthenticatorData(authData)?.aaguid);
  } catch { return null; }
}

function deviceLabel(req) {
  const ua = req.headers.get("User-Agent") || "";
  if (/iPhone/.test(ua)) return "iPhone";
  if (/iPad/.test(ua)) return "iPad";
  if (/Android/.test(ua)) return "Android phone";
  if (/Mac OS/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows PC";
  return "Passkey";
}
