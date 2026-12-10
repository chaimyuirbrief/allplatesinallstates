// Helpers shared by the console's two handler files: src/console_api.js (people, roles,
// invitations, streaks, sessions, audit) and src/console_security.js (settings, security
// visitors, allowlist, deny list, country rule, devices, alerts).
import { ROLE_LABEL } from "./roles.js";
import { writeAudit } from "./audit.js";
import { raiseAlert } from "./security.js";

export const DAY = 864e5;
export const HEADERS = {
  "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
};

export class ConsoleError extends Error {
  constructor(status, code, sentence, extra = {}) { super(sentence); this.status = status; this.code = code; this.extra = extra; }
}
export const fail = (status, code, sentence, extra) => { throw new ConsoleError(status, code, sentence, extra); };
export const json = (value, status = 200) => new Response(JSON.stringify({ ok: true, ...value }), { status, headers: HEADERS });
export const errorResponse = (e) => new Response(JSON.stringify({ ok: false, code: e.code, error: e.message, ...e.extra }), { status: e.status, headers: HEADERS });
export const iso = (ms) => (ms == null || ms === 0 ? null : new Date(ms).toISOString());
export const personRef = (id, email, name) => (id == null ? null : { id: String(id), name: name || email || `account ${id}`, ...(email ? { username: email } : {}) });
export const mask = (e) => String(e || "").replace(/^(.).*(@.*)$/, "$1•••$2");
export function limitOf(url, fallback = 50) { const n = Number(url.searchParams.get("limit")); return Number.isInteger(n) && n > 0 ? Math.min(n, 200) : fallback; }
export function cursorOf(url) { const n = Number(url.searchParams.get("cursor")); return Number.isInteger(n) && n > 0 ? n : 0; }
export const text = (v, max) => {
  if (v == null) return null;
  const t = String(v).replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return t ? t.slice(0, max) : null;
};

// Who may do what, for the refusal sentence.
export const WHO = {
  "people.role": "Admins and above", "people.suspend": "Admins and above", "people.lock": "Admins and above", "people.email": "Admins and above",
  "sessions.view": "Admins and above", "sessions.revoke": "Admins and above", "invites.view": "Admins and above", "invites.manage": "Admins and above",
  "security.view": "Admins and above", "ips.view": "Admins and above", "devices.view": "Admins and above", "alerts.view": "Admins and above",
  "settings.view": "Admins and above", "audit.export": "Admins and above",
  "people.delete": "Super admins and the owner", "people.disable": "Super admins and the owner", "ips.manage": "Super admins and the owner",
  "devices.manage": "Super admins and the owner", "settings.manage": "Super admins and the owner", "alerts.test": "Super admins and the owner",
  "audit.revert": "Super admins and the owner",
};
export function need(c, cap) {
  if (!c.caps.includes(cap)) fail(403, "forbidden", `${WHO[cap] || "Higher tiers"} can do that; you are ${ROLE_LABEL[c.admin.role]}.`, { perm: cap });
}

// Staff actions that also email a security alert to the owner and super admins.
const ALERTS = {
  settings_change: "Settings changed", country_rule: "Country rule changed", ip_allow_add: "IP allowlist entry added", ip_allow_edit: "IP allowlist entry changed",
  ip_allow_remove: "IP allowlist entry removed", deny_add: "Address blocked", deny_remove: "Address unblocked", device_approve: "Device approved",
  device_block: "Device blocked", device_unblock: "Device unblocked", audit_revert: "A change was reverted", disable_account: "Account closed",
  delete_account: "Account deleted", mfa_required: "Second-factor rule changed", mfa_email_toggle: "Email codes changed for someone",
};

/** Write one audit row for this console request (and alert when the action calls for one). */
export async function audit(c, { action, targetType, target, reason, undo, outcome, alert = true }) {
  const id = await writeAudit(c.env, {
    created_at: c.now, actor_id: c.admin.id, actor_email: c.admin.email, action, target_type: targetType, target_id: target, reason: reason ?? null,
    ip_addr: c.ip, outcome: outcome ?? null, undo,
  });
  if (alert && (ALERTS[action] || (action === "set_role" && /→ (Owner|Super admin|Admin)$/.test(reason || "")))) {
    await raiseAlert(c.env, {
      event: action, key: `${targetType}:${target}`, ip: c.ip, actorId: c.admin.id, actorLabel: c.admin.email, auditId: id,
      subject: `${ALERTS[action] || "Staff role changed"} by ${c.admin.email}`,
      lines: [`${ALERTS[action] || "Staff role changed"}.`, "", `Who: ${c.admin.email} (${ROLE_LABEL[c.admin.role]})`, `From: ${c.ip || "unknown address"}`,
        `What: ${reason || action}`, "", `Audit entry #${id}. Open the admin console's Audit log to see it${undo ? " or revert it" : ""}.`],
    }).catch((e) => console.error("alert failed", e?.message));
  }
  return id;
}
