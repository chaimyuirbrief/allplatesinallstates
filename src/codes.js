// Six-digit codes sent by email: confirm an address, reset a password, or finish signing in.
import { json, limit, tooMany, hmac, randomCode, timingSafeEq } from "./lib.js";

const CODE_MS = 15 * 60 * 1000;
const CODE_TRIES = 5;

/* ------------------------------------------------------------------ *
 * Email codes
 * ------------------------------------------------------------------ */
export async function sendCode(env, userId, email, purpose) {
  if (!(await limit(env, "code-email", email, 5, 3600))) return { ok: false, res: tooMany() };
  const code = randomCode();
  await env.DB.prepare("INSERT INTO codes (user_id, purpose, code_hash, expires_at, tries) VALUES (?,?,?,?,0) ON CONFLICT(user_id, purpose) DO UPDATE SET code_hash=excluded.code_hash, expires_at=excluded.expires_at, tries=0")
    .bind(userId, purpose, await hmac(env, `${purpose}:${userId}:${code}`), Date.now() + CODE_MS).run();

  const what = { verify: "confirm your email", reset: "reset your password", login: "finish signing in" }[purpose];
  const subject = { verify: `${code} is your All Plates confirmation code`, reset: `${code} is your All Plates password reset code`, login: `${code} is your All Plates sign-in code` }[purpose];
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

export async function useCode(env, userId, purpose, code) {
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
