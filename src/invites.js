// Invitations: staff invite someone by email, optionally to a staff role.
// The role is granted only when that address is confirmed (by its emailed code),
// so whoever controls the inbox is who gets it. The link just pre-fills sign-up.
import { json, sha256, b64u, sendMail, escHtml, session } from "./lib.js";
import { ROLE_LABEL, rank, isRole } from "./roles.js";

export const newToken = () => b64u(crypto.getRandomValues(new Uint8Array(24)));
export const inviteLink = (env, token) => `https://${env.CANONICAL_HOST}/?invite=${token}#more`;

// After an address is confirmed (sign-up code, sign-in): apply its pending invitations.
export async function applyInvites(env, user) {
  const now = Date.now();
  const { results } = await env.DB.prepare(
    "SELECT id, role, invited_by FROM invitations WHERE email = ? AND status = 'pending' AND expires_at > ? ORDER BY id"
  ).bind(user.email, now).all();
  if (!results.length) return null;
  const current = (await env.DB.prepare("SELECT role FROM roles WHERE email = ?").bind(user.email).first())?.role || "member";
  let best = current;
  for (const inv of results) if (isRole(inv.role) && rank(inv.role) < rank(best)) best = inv.role;
  const stmts = [env.DB.prepare("UPDATE invitations SET status = 'accepted', accepted_at = ? WHERE email = ? AND status = 'pending' AND expires_at > ?").bind(now, user.email, now)];
  if (best !== current && best !== "member" && best !== "owner") {
    const by = results.find((r) => r.role === best)?.invited_by ?? null;
    stmts.push(env.DB.prepare("INSERT INTO roles (email, role, granted_at, granted_by) VALUES (?,?,?,?) ON CONFLICT(email) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at, granted_by = excluded.granted_by").bind(user.email, best, now, by));
    stmts.push(env.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?)")
      .bind(now, by, null, "invitation_accepted", "account", String(user.id), `${ROLE_LABEL[current]} → ${ROLE_LABEL[best]}`, null));
  }
  await env.DB.batch(stmts);
  return best;
}

// GET /api/invite?token=… : what the sign-up form shows ("You're invited as Admin").
export async function inviteInfo(req, env, url) {
  const token = url.searchParams.get("token") || "";
  if (!/^[A-Za-z0-9_-]{20,64}$/.test(token)) return json({ ok: false, error: "That invitation link isn't valid." }, 404);
  const inv = await env.DB.prepare("SELECT email, role, status, expires_at FROM invitations WHERE token_hash = ?").bind(await sha256(token)).first();
  if (!inv || inv.status === "revoked") return json({ ok: false, error: "That invitation link isn't valid." }, 404);
  if (inv.status === "accepted") return json({ ok: false, error: "That invitation has been used. Sign in instead." }, 410);
  if (inv.expires_at < Date.now()) return json({ ok: false, error: "That invitation has expired. Ask for a new one." }, 410);
  // Already signed in as the invited address: accept it now.
  const s = await session(req, env);
  if (s && s.email === inv.email) {
    const role = await applyInvites(env, { id: s.user_id, email: s.email });
    return json({ ok: true, accepted: true, email: inv.email, role: role || inv.role, role_label: ROLE_LABEL[role || inv.role] || "Member" });
  }
  const exists = await env.DB.prepare("SELECT 1 FROM users WHERE email = ? AND verified_at IS NOT NULL").bind(inv.email).first();
  return json({ ok: true, email: inv.email, role: inv.role, role_label: ROLE_LABEL[inv.role] || "Member", has_account: !!exists });
}

export async function sendInviteEmail(env, { email, name, role, token, inviter, days, existing }) {
  const link = inviteLink(env, token);
  const admin = `https://${env.ADMIN_HOST}/`;
  const staff = role !== "member";
  const roleText = staff ? ` as ${/^[AEIOU]/.test(ROLE_LABEL[role]) ? "an" : "a"} ${ROLE_LABEL[role]}` : "";
  const hi = name ? `Hi ${name},` : "Hi,";
  const subject = existing && staff ? `You're now ${ROLE_LABEL[role]} on All Plates in All States` : `You're invited to All Plates in All States${roleText}`;
  const lead = existing && staff
    ? `${inviter} made you ${ROLE_LABEL[role]} on All Plates in All States. Sign in with your usual account to start.`
    : `${inviter} invited you to join All Plates in All States${roleText}: the game of spotting every state's license plate in every state.`;
  const step = existing ? "Sign in" : "Create your account";
  const after = staff ? `Once you're in, the admin console is at ${admin}` : "";
  const text = `${hi}\n\n${lead}\n\n${step}: ${link}\n\nUse this email address (${email}). ${existing ? "" : `The link works for ${days} days. `}${after}\n\nIf you weren't expecting this, you can ignore it.\n\nAll Plates in All States\nhttps://${env.CANONICAL_HOST}/`;
  const html = `<div style="font-family:system-ui,sans-serif;max-width:480px;margin:auto;padding:24px;color:#14181d">
<div style="display:inline-block;background:#0e6b4b;color:#fff;border:2px solid #fff;box-shadow:0 0 0 2px #0e6b4b;border-radius:6px;padding:2px 8px;font-weight:800">50×50</div>
<p>${escHtml(hi)}</p><p>${escHtml(lead)}</p>
<p style="margin:24px 0"><a href="${escHtml(link)}" style="background:#0e6b4b;color:#fff;text-decoration:none;font-weight:800;padding:12px 20px;border-radius:10px;display:inline-block">${step}</a></p>
<p style="color:#555">Use this email address (${escHtml(email)}).${existing ? "" : ` The link works for ${days} days.`}${staff ? ` Once you're in, the admin console is at <a href="${admin}">${escHtml(env.ADMIN_HOST)}</a>.` : ""}</p>
<p style="color:#888;font-size:13px">If you weren't expecting this, you can ignore it. · <a href="https://${env.CANONICAL_HOST}/">${env.CANONICAL_HOST}</a></p></div>`;
  return sendMail(env, { to: email, subject, text, html });
}
