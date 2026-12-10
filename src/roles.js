// Staff tiers, highest first: 1 owner, 2 super admin, 3 admin, 4 assistant admin, 5 member (everyone else).
// Staff act only on people in a lower tier, and give only roles below their own.
export const RANK = { owner: 1, superadmin: 2, admin: 3, assistant_admin: 4, member: 5 };
export const ROLE_LABEL = { owner: "Owner", superadmin: "Super admin", admin: "Admin", assistant_admin: "Assistant admin", member: "Member" };
export const ROLE_TONE = { owner: "danger", superadmin: "danger", admin: "warn", assistant_admin: "info", member: "muted" };
export const STAFF = ["owner", "superadmin", "admin", "assistant_admin"];
export const ROLES = [...STAFF, "member"];

export const rank = (role) => RANK[role || "member"] ?? 5;
export const isRole = (r) => Object.hasOwn(RANK, r);
// Roles someone may give (or invite to): every tier strictly below their own. The owner is never given.
export const grantable = (actor) => ROLES.filter((r) => r !== "owner" && rank(r) > rank(actor));

const ASSISTANT = ["overview.view", "people.view", "people.edit", "people.status", "roles.view", "streaks.view", "audit.view"];
const ADMIN = [...ASSISTANT, "people.role", "people.suspend", "people.lock", "people.email", "sessions.view", "sessions.revoke", "invites.view", "invites.manage", "emails.full",
  "security.view", "ips.view", "devices.view", "alerts.view", "settings.view", "audit.export"];
const SUPER = [...ADMIN, "people.delete", "people.disable", "ips.manage", "devices.manage", "settings.manage", "alerts.test", "audit.revert"];
export const CAPS = { owner: SUPER, superadmin: SUPER, admin: ADMIN, assistant_admin: ASSISTANT, member: [] };

export const ROLE_INFO = {
  owner: "Everything, including naming super admins. Set by hand in the database.",
  superadmin: "Everything on accounts below them, including deleting and closing accounts and naming admins; changes settings, the allowlist, deny list, country rule and devices; reverts audited changes.",
  admin: "Invites people, names assistant admins, suspends, locks and signs out players, emails them, sees full emails, and reads the security pages.",
  assistant_admin: "Keeps the leaderboards clean: renames players and hides them. Sees masked emails.",
  member: "A player. No console access.",
};
