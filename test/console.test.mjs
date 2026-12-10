// The admin console's full suite: every /api/console/* endpoint the Console kit calls,
// tier checks ("staff act only on people below their tier"), validation, self-lockout
// guards, the gate, the auto-blacklist, alerts and the hash-chained, revertible audit log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeSite, ADMIN, SITE } from "./_console.mjs";
import { FEATURES } from "../src/console_api.js";
import { matchesCidr, cidrProblem } from "../src/ip.js";
import { scoreVisitor } from "../src/security.js";
import { CAPS } from "../src/roles.js";

const ok = (r, msg) => assert.ok(r.status === 200 || r.status === 201, `${msg || ""} ${r.status} ${JSON.stringify(r.data).slice(0, 300)}`);
const code = (r, status, c) => { assert.equal(r.status, status, JSON.stringify(r.data).slice(0, 300)); if (c) assert.equal(r.data.code, c); };

/* ---------- features and capabilities ---------- */
test("features: everything that fits this site is on; the rest is off on purpose", () => {
  const off = Object.entries(FEATURES).filter(([, v]) => !v).map(([k]) => k).sort();
  assert.deepEqual(off, ["access_requests", "people_account_type", "people_create", "people_multi_role", "people_permissions", "people_phones", "streak_restores"]);
  for (const k of ["settings", "security", "ip_allowlist", "deny_list", "country_rule", "devices", "alerts", "people_lock", "people_disable", "people_email",
    "mfa_email_toggle", "mfa_require", "roles_rank", "ip_tiers", "ip_link_person", "deny_auto", "deny_expiry", "country_deny_mode", "device_approval",
    "device_block", "visitors_detail", "visitors_export", "audit_revert", "audit_verify", "audit_export", "alerts_test"]) assert.equal(FEATURES[k], true, k);
});

test("capabilities climb with the tier, and each tier holds everything the one below holds", () => {
  const order = ["assistant_admin", "admin", "superadmin", "owner"];
  for (let i = 1; i < order.length; i++) for (const cap of CAPS[order[i - 1]]) assert.ok(CAPS[order[i]].includes(cap), `${order[i]} lacks ${cap}`);
  assert.ok(!CAPS.assistant_admin.includes("security.view"));
  assert.ok(CAPS.admin.includes("security.view") && !CAPS.admin.includes("ips.manage"));
  assert.ok(CAPS.superadmin.includes("audit.revert") && CAPS.superadmin.includes("settings.manage"));
});

test("bootstrap reports the features and the caller's permissions", async () => {
  const s = await makeSite();
  const o = await s.con("GET", "/bootstrap", { as: "owner" });
  ok(o);
  assert.equal(o.data.features.settings, true);
  assert.ok(o.data.perms.includes("ips.manage"));
  const a = await s.con("GET", "/bootstrap", { as: "assistant" });
  assert.ok(!a.data.perms.includes("security.view"));
  assert.ok(a.data.enums.statuses.some((x) => x.value === "locked"));
});

test("each security section refuses a tier without its permission", async () => {
  const s = await makeSite();
  for (const [path, who] of [["/settings", "assistant"], ["/security/visitors", "assistant"], ["/ips", "assistant"], ["/deny", "assistant"], ["/country-rule", "assistant"],
    ["/devices", "assistant"], ["/alerts", "assistant"], ["/security/visitors/export", "assistant"], ["/audit/export", "assistant"]]) {
    code(await s.con("GET", path, { as: who }), 403, "forbidden");
    ok(await s.con("GET", path, { as: "admin" }), `admin ${path}`);
  }
  for (const [m, path, body] of [["PATCH", "/settings", { values: { alerts_enabled: false } }], ["POST", "/ips", { ip_or_cidr: "192.0.2.1" }], ["POST", "/deny", { ip_or_cidr: "192.0.2.9" }],
    ["PUT", "/country-rule", { mode: "off", countries: [] }], ["POST", "/alerts/test", {}]]) {
    const r = await s.con(m, path, { as: "admin", body });
    code(r, 403, "forbidden");
    assert.match(r.data.error, /Super admins and the owner/);
  }
  code(await s.con("GET", "/settings", { as: "player" }), 403, "forbidden");
  code(await s.con("GET", "/settings"), 401, "unauthenticated");
});

/* ---------- settings ---------- */
test("settings: shape, validation, saving, and the audit + alert they leave", async () => {
  const s = await makeSite();
  const g = await s.con("GET", "/settings", { as: "superadmin" });
  ok(g);
  assert.equal(g.data.save, "group");
  assert.ok(g.data.groups.some((x) => x.key === "autoblock"));
  const item = g.data.items.find((i) => i.key === "autoblock_failed_logins");
  assert.equal(item.type, "int"); assert.equal(item.value, 25);
  assert.ok(g.data.items.find((i) => i.key === "alerts_to").value.includes("owner@example.com"));

  code(await s.con("PATCH", "/settings", { as: "superadmin", body: { values: { autoblock_failed_logins: 99999 } } }), 400, "validation");
  code(await s.con("PATCH", "/settings", { as: "superadmin", body: { values: { nope: 1 } } }), 400, "validation");
  code(await s.con("PATCH", "/settings", { as: "superadmin", body: { values: { country_mode: "deny" } } }), 400, "validation");

  const p = await s.con("PATCH", "/settings", { as: "superadmin", body: { values: { autoblock_failed_logins: 40, alerts_enabled: true } } });
  ok(p);
  assert.deepEqual(p.data.changed, ["autoblock_failed_logins"]);
  assert.equal(p.data.items[0].value, 40);
  const row = await s.one("SELECT * FROM admin_audit WHERE action = 'settings_change' ORDER BY id DESC");
  assert.match(row.reason, /25 a day → 40 a day/);
  assert.equal(row.undo_kind, "settings");
  assert.ok(s.mail.some((m) => /Settings changed/.test(m.subject)), "alert emailed");
  assert.deepEqual(s.mail.filter((m) => /Settings changed/.test(m.subject)).map((m) => m.to).sort(), ["owner@example.com", "superadmin@example.com"]);
});

test("settings: the allowlist, device approval and staff MFA can't be turned on in a way that locks you out", async () => {
  const s = await makeSite();
  let r = await s.con("PATCH", "/settings", { as: "owner", body: { values: { admin_allowlist: true } } });
  code(r, 409, "self_lockout");
  assert.match(r.data.error, /203\.0\.113\.10/);
  ok(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "203.0.113.0/24", label: "Home" } }));
  r = await s.con("PATCH", "/settings", { as: "owner", body: { values: { admin_allowlist: true } } });
  ok(r);
  assert.match(r.data.warnings[0], /Only 1 allowlist entry/);
  // Now the admin host refuses everyone else, the sign-in page included; the site is untouched.
  code(await s.call("GET", "/sign-in", { ip: "198.51.100.77" }), 403);
  ok(await s.call("GET", "/", { host: SITE, ip: "198.51.100.77" }));
  ok(await s.call("POST", "/api/login", { host: SITE, ip: "198.51.100.77", body: { email: "player@example.com", password: "correct horse battery" } }));

  code(await s.con("PATCH", "/settings", { as: "owner", body: { values: { device_approval: true } } }), 409, "self_lockout");
  const dev = (await s.con("GET", "/devices", { as: "owner" })).data.items.find((d) => d.current);
  assert.ok(dev, "the owner's browser is listed as this device");
  assert.equal(dev.status, "pending");
  ok(await s.con("POST", `/devices/${dev.id}/approve`, { as: "owner", body: { label: "Owner laptop" } }));
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { device_approval: true } } }));
  // The super admin's browser isn't approved: refused by the console.
  code(await s.con("GET", "/overview", { as: "superadmin" }), 403, "device_not_approved");

  code(await s.con("PATCH", "/settings", { as: "owner", body: { values: { staff_mfa_required: true } } }), 409, "self_lockout");
  await s.DB.prepare("UPDATE users SET totp_secret = 'x' WHERE id = ?").bind(s.people.owner.id).run();
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { staff_mfa_required: true } } }));
  // Staff with no second factor can't use the console now.
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { device_approval: false } } }));
  code(await s.con("GET", "/overview", { as: "admin" }), 403, "mfa_required");
});

/* ---------- IP allowlist ---------- */
test("ips: validation, tiers, linking staff, and the lockout guard on edit and remove", async () => {
  const s = await makeSite();
  for (const bad of ["", "nope", "10.0.0.0/0", "300.1.1.1", "2001:db8::/129"]) code(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: bad } }), 400, "validation");
  code(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "192.0.2.1", tier: 7 } }), 400, "validation");
  code(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "192.0.2.1", expires_at: "2001-01-01" } }), 400, "validation");
  code(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "192.0.2.1", person_id: s.people.player.id } }), 400, "validation");
  // A super admin can't link an entry to the owner (a higher tier) or to another super admin.
  code(await s.con("POST", "/ips", { as: "superadmin", body: { ip_or_cidr: "192.0.2.1", person_id: s.people.owner.id } }), 403, "forbidden");
  const a = await s.con("POST", "/ips", { as: "superadmin", body: { ip_or_cidr: "192.0.2.0/28", tier: "2", label: "Admin's home", person_id: s.people.admin.id, expires_at: "2099-01-01" } });
  assert.equal(a.status, 201);
  const list = await s.con("GET", "/ips", { as: "admin" });
  ok(list);
  const e = list.data.items[0];
  assert.equal(e.tier, 2); assert.equal(e.person.id, String(s.people.admin.id)); assert.match(e.expires_at, /^2099-01-01T23:59/);
  assert.equal(list.data.tiers.length, 3);
  assert.ok(!list.data.people.some((p) => p.id === String(s.people.owner.id)), "only staff below you (and you) can be linked");
  assert.equal(list.data.can_manage, false);
  // The record's Addresses tab shows it.
  const rec = await s.con("GET", `/people/${s.people.admin.id}`, { as: "owner" });
  assert.equal(rec.data.ips[0].ip_or_cidr, "192.0.2.0/28");
  assert.equal(rec.data.actions.ip_allow.allowed, true);
  assert.equal((await s.con("GET", `/people/${s.people.player.id}`, { as: "owner" })).data.actions.ip_allow.allowed, false);

  // Lockout: enforce with the owner's own address covered by one entry, then try to remove/narrow it.
  const mine = await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "203.0.113.10", tier: 1 } });
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { admin_allowlist: true } } }));
  code(await s.con("DELETE", `/ips/${mine.data.id}`, { as: "owner" }), 409, "self_lockout");
  code(await s.con("PATCH", `/ips/${mine.data.id}`, { as: "owner", body: { ip_or_cidr: "203.0.113.11" } }), 409, "self_lockout");
  code(await s.con("PATCH", `/ips/${mine.data.id}`, { as: "owner", body: { tier: 0 } }), 409, "self_lockout");
  ok(await s.con("PATCH", `/ips/${mine.data.id}`, { as: "owner", body: { label: "Office" } }));
  // With a second entry covering the owner, removing the first is fine.
  ok(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "203.0.113.0/24" } }).then((r) => ({ ...r, status: r.status === 201 ? 200 : r.status })));
  ok(await s.con("DELETE", `/ips/${mine.data.id}`, { as: "owner" }));
  assert.equal(await s.one("SELECT count(*) AS n FROM admin_audit WHERE action LIKE 'ip_allow_%'").then((r) => r.n), 5);
});

/* ---------- deny list and the gate ---------- */
test("deny: can't block yourself; a block refuses the admin host and the site's API writes, never page views", async () => {
  const s = await makeSite();
  code(await s.con("POST", "/deny", { as: "owner", body: { ip_or_cidr: "203.0.113.0/24" } }), 409, "self_lockout");
  code(await s.con("POST", "/deny", { as: "owner", body: { ip_or_cidr: "x" } }), 400, "validation");
  // The player has a session from 198.51.100.5; blocking that address ends it.
  const pid = s.people.player.id;
  const r = await s.con("POST", "/deny", { as: "owner", body: { ip_or_cidr: `198.51.100.${pid}`, reason: "Spam sign-ups", expires_at: "2099-12-31" } });
  assert.equal(r.status, 201);
  assert.equal(r.data.sessions_killed, 1);
  const ip = `198.51.100.${pid}`;
  code(await s.call("POST", "/api/login", { host: SITE, ip, body: { email: "player@example.com", password: "x" } }), 403, "blocked");
  code(await s.call("POST", "/api/signup", { host: SITE, ip, body: {} }), 403, "blocked");
  code(await s.call("PUT", "/api/progress", { host: SITE, ip, body: {} }), 403, "blocked");
  ok(await s.call("GET", "/", { host: SITE, ip }), "game pages stay open");
  code(await s.call("GET", "/sign-in", { ip }), 403);
  const list = await s.con("GET", "/deny", { as: "admin" });
  assert.equal(list.data.items[0].source, "manual");
  assert.equal(list.data.items[0].reason, "Spam sign-ups");
  // Edit, then unblock.
  ok(await s.con("PATCH", `/deny/${r.data.id}`, { as: "owner", body: { expires_at: "" } }));
  assert.equal((await s.con("GET", "/deny", { as: "owner" })).data.items[0].expires_at, null);
  ok(await s.con("POST", `/deny/${r.data.id}/unblock`, { as: "owner", body: { readd_allowlist: true } }));
  code(await s.call("POST", "/api/login", { host: SITE, ip, body: { email: "player@example.com", password: "x" } }), 401);
});

test("auto-blacklist: repeated failed sign-ins block an address, with evidence and an alert", async () => {
  const s = await makeSite();
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { autoblock_failed_logins: 5 } } }));
  const ip = "192.0.2.66";
  for (let i = 0; i < 5; i++) await s.call("POST", "/api/login", { host: SITE, ip, ua: "python-requests/2.31", body: { email: `victim${i}@example.com`, password: "nope" } });
  const deny = (await s.con("GET", "/deny", { as: "owner" })).data.items;
  const auto = deny.find((d) => d.ip_or_cidr === ip);
  assert.ok(auto, "auto entry");
  assert.equal(auto.source, "auto"); assert.equal(auto.trigger, "failed_logins");
  assert.ok(auto.evidence.some((e) => /5 failed sign-ins/.test(e.value)));
  assert.ok(auto.expires_at, "auto blocks expire");
  assert.ok(s.mail.some((m) => /Blocked automatically: 192\.0\.2\.66/.test(m.subject)));
  code(await s.call("POST", "/api/login", { host: SITE, ip, body: { email: "x@example.com", password: "nope" } }), 403, "blocked");
  const audit = await s.one("SELECT * FROM admin_audit WHERE action = 'autoblock'");
  assert.equal(audit.actor_id, null);
});

test("auto-blacklist: scanner paths on the admin host, but never an allowlisted address or the owner's", async () => {
  const s = await makeSite();
  for (const p of ["/.env", "/wp-login.php", "/.git/config"]) await s.call("GET", p, { ip: "192.0.2.77", ua: "" });
  assert.ok((await s.con("GET", "/deny", { as: "owner" })).data.items.some((d) => d.ip_or_cidr === "192.0.2.77" && d.trigger === "decoy"));
  // The owner signed in from 198.51.100.1: scanning from there alerts instead of blocking.
  const ownerIp = `198.51.100.${s.people.owner.id}`;
  for (const p of ["/.env", "/wp-login.php", "/.git/config"]) await s.call("GET", p, { ip: ownerIp });
  assert.ok(!(await s.con("GET", "/deny", { as: "owner" })).data.items.some((d) => d.ip_or_cidr === ownerIp));
  const alert = await s.one("SELECT * FROM security_alerts WHERE event = 'autoblock_skipped'");
  assert.equal(alert.owner_lockout, 1);
});

/* ---------- country rule ---------- */
test("country rule: admin host only, unknown countries pass, allowlist wins, and no self-lockout", async () => {
  const s = await makeSite();
  code(await s.con("PUT", "/country-rule", { as: "owner", body: { mode: "maybe", countries: [] } }), 400, "validation");
  code(await s.con("PUT", "/country-rule", { as: "owner", body: { mode: "allow", countries: ["USA"] } }), 400, "validation");
  code(await s.con("PUT", "/country-rule", { as: "owner", country: "US", body: { mode: "allow", countries: ["CA"] } }), 409, "self_lockout");
  code(await s.con("PUT", "/country-rule", { as: "owner", country: "US", body: { mode: "deny", countries: ["US"] } }), 409, "self_lockout");
  const r = await s.con("PUT", "/country-rule", { as: "owner", country: "US", body: { mode: "deny", countries: ["ru", "KP"] } });
  ok(r);
  assert.deepEqual(r.data.countries, ["RU", "KP"]);
  const g = await s.con("GET", "/country-rule", { as: "admin", country: "US" });
  assert.equal(g.data.mode, "deny"); assert.equal(g.data.your_country, "US"); assert.equal(g.data.can_manage, false);
  code(await s.call("GET", "/sign-in", { country: "RU", ip: "192.0.2.5" }), 403);
  ok(await s.call("GET", "/sign-in", { country: "XX", ip: "192.0.2.5" }));
  ok(await s.call("GET", "/sign-in", { country: "T1", ip: "192.0.2.5" }));
  ok(await s.call("POST", "/api/login", { host: SITE, country: "RU", ip: "192.0.2.5", body: { email: "player@example.com", password: "correct horse battery" } }));
  ok(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "192.0.2.5" } }).then((x) => ({ ...x, status: x.status === 201 ? 200 : x.status })));
  ok(await s.call("GET", "/sign-in", { country: "RU", ip: "192.0.2.5" }), "allowlisted address passes");
});

/* ---------- devices ---------- */
test("devices: approval gates admin sign-in, blocking refuses the browser, tiers and self-lockout apply", async () => {
  const s = await makeSite();
  // Browsers are noted when staff use the console.
  await s.con("GET", "/overview", { as: "owner" });
  await s.con("GET", "/overview", { as: "superadmin" });
  await s.con("GET", "/overview", { as: "admin" });
  let list = await s.con("GET", "/devices", { as: "owner" });
  ok(list);
  assert.equal(list.data.counts.pending, 3);
  const first = list.data.items;
  const id = (who) => first.find((d) => d.person?.id === String(s.people[who].id)).id;
  // A super admin can't act on the owner's device.
  code(await s.con("POST", `/devices/${id("owner")}/approve`, { as: "superadmin" }), 403, "forbidden");
  code(await s.con("POST", `/devices/${id("owner")}/block`, { as: "owner" }), 409, "self_lockout");
  code(await s.con("POST", `/devices/${id("admin")}/approve`, { as: "admin" }), 403, "forbidden");
  ok(await s.con("POST", `/devices/${id("owner")}/approve`, { as: "owner", body: { label: "Laptop" } }));
  ok(await s.con("POST", `/devices/${id("superadmin")}/approve`, { as: "owner" }));
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { device_approval: true } } }));
  code(await s.con("DELETE", `/devices/${id("owner")}`, { as: "owner" }), 409, "self_lockout");
  // The admin's browser isn't approved: a correct password on the admin host is refused, and no session is left.
  const before = (await s.one("SELECT count(*) AS n FROM sessions WHERE user_id = ?", s.people.admin.id)).n;
  const login = await s.call("POST", "/api/login", { device: s.people.admin.device, body: { email: "admin@example.com", password: "correct horse battery" } });
  code(login, 403, "device_pending");
  assert.equal((await s.one("SELECT count(*) AS n FROM sessions WHERE user_id = ?", s.people.admin.id)).n, before);
  // The owner's approved browser signs in fine.
  ok(await s.call("POST", "/api/login", { device: s.people.owner.device, body: { email: "owner@example.com", password: "correct horse battery" } }));
  // Block the admin's browser: the admin host refuses it outright.
  ok(await s.con("POST", `/devices/${id("admin")}/block`, { as: "superadmin", body: { reason: "Lost" } }));
  code(await s.call("GET", "/sign-in", { device: s.people.admin.device }), 403);
  list = await s.con("GET", "/devices?status=blocked", { as: "owner" });
  assert.equal(list.data.items[0].reason, "Lost");
  assert.equal(list.data.gating, true);
  ok(await s.con("POST", `/devices/${id("admin")}/unblock`, { as: "superadmin" }));
  const one = await s.con("GET", `/devices/${id("admin")}`, { as: "owner" });
  ok(one);
  assert.equal(one.data.device.status, "pending");
  ok(await s.con("PATCH", `/devices/${id("superadmin")}`, { as: "owner", body: { label: "Desk" } }));
  // Revoke every device of the super admin from their record.
  const rv = await s.con("POST", `/people/${s.people.superadmin.id}/devices/revoke`, { as: "owner" });
  ok(rv);
  assert.equal(rv.data.revoked, 1);
});

/* ---------- people: lock, disable, email, MFA rules ---------- */
test("people: lock and unlock, with sign-in refused while locked", async () => {
  const s = await makeSite();
  const pid = s.people.player.id;
  code(await s.con("POST", `/people/${pid}/lock`, { as: "assistant", body: { minutes: 60 } }), 403, "forbidden");
  code(await s.con("POST", `/people/${s.people.superadmin.id}/lock`, { as: "admin", body: { minutes: 60 } }), 403, "forbidden");
  code(await s.con("POST", `/people/${pid}/lock`, { as: "admin", body: { minutes: -1 } }), 400, "validation");
  const r = await s.con("POST", `/people/${pid}/lock`, { as: "admin", body: { minutes: 60 } });
  ok(r);
  assert.equal(r.data.ended, 1);
  code(await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } }), 403, "locked");
  const rec = await s.con("GET", `/people/${pid}`, { as: "admin" });
  assert.equal(rec.data.person.status, "locked");
  assert.ok(rec.data.person.locked_until);
  assert.equal(rec.data.actions.lock.allowed, false);
  ok(await s.con("POST", `/people/${pid}/unlock`, { as: "admin" }));
  ok(await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } }));
  // Failed passwords are counted and shown; unlock resets them.
  await s.call("POST", "/api/login", { host: SITE, body: { email: "player2@example.com", password: "wrong" } });
  assert.equal((await s.con("GET", `/people/${s.people.player2.id}`, { as: "admin" })).data.person.failed_logins, 1);
  // Lock with no end.
  ok(await s.con("POST", `/people/${pid}/lock`, { as: "admin", body: { minutes: null } }));
  const forever = await s.con("GET", `/people/${pid}`, { as: "admin" });
  assert.equal(forever.data.person.status, "locked"); assert.equal(forever.data.person.locked_until, null);
  ok(await s.con("GET", "/people?status=locked", { as: "admin" }).then((x) => { assert.equal(x.data.items.length, 1); return x; }));
});

test("people: disable (close) is for super admins, refuses sign-in, hides from leaderboards, and reinstates", async () => {
  const s = await makeSite();
  const pid = s.people.player.id;
  code(await s.con("POST", `/people/${pid}/status`, { as: "admin", body: { status: "disabled" } }), 403, "forbidden");
  code(await s.con("POST", `/people/${s.people.admin.id}/status`, { as: "superadmin", body: { status: "disabled" } }), 403, "forbidden");
  ok(await s.con("POST", `/people/${pid}/status`, { as: "superadmin", body: { status: "disabled", reason: "Asked us to close it" } }));
  const login = await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } });
  code(login, 403);
  assert.match(login.data.error, /closed/);
  const rec = await s.con("GET", `/people/${pid}`, { as: "admin" });
  assert.equal(rec.data.person.status, "disabled");
  assert.equal(rec.data.actions.activate.allowed, false, "an admin can't reopen a closed account");
  code(await s.con("POST", `/people/${pid}/status`, { as: "admin", body: { status: "active" } }), 403);
  ok(await s.con("POST", `/people/${pid}/status`, { as: "superadmin", body: { status: "active" } }));
  ok(await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } }));
});

test("people: staff email a player, rate-limited and audited without the body", async () => {
  const s = await makeSite();
  const pid = s.people.player.id;
  code(await s.con("POST", `/people/${pid}/email`, { as: "assistant", body: { subject: "Hi", body: "x" } }), 403, "forbidden");
  code(await s.con("POST", `/people/${pid}/email`, { as: "admin", body: { subject: "", body: "x" } }), 400, "validation");
  code(await s.con("POST", `/people/${s.people.owner.id}/email`, { as: "admin", body: { subject: "Hi", body: "x" } }), 403, "forbidden");
  const r = await s.con("POST", `/people/${pid}/email`, { as: "admin", body: { subject: "About your road name", body: "Please pick a new one.\n\nThanks" } });
  ok(r);
  const m = s.mail.at(-1);
  assert.equal(m.to, "player@example.com"); assert.equal(m.subject, "About your road name");
  assert.match(m.text, /Please pick a new one/); assert.match(m.html, /&lt;|Please/);
  const a = await s.one("SELECT reason FROM admin_audit WHERE action = 'email_player'");
  assert.equal(a.reason, 'Subject: "About your road name"');
});

test("people: email-code toggle and the per-person second-factor rule change how sign-in works", async () => {
  const s = await makeSite();
  const pid = s.people.player.id;
  // No passkey or app: the email code can't be turned off.
  code(await s.con("POST", `/people/${pid}/mfa/email`, { as: "admin", body: { enabled: false } }), 409, "conflict");
  // Require a second step: a password sign-in now asks for the emailed code.
  code(await s.con("POST", `/people/${pid}/mfa/required`, { as: "assistant", body: { required: true } }), 403, "forbidden");
  code(await s.con("POST", `/people/${pid}/mfa/required`, { as: "admin", body: { required: "yes" } }), 400, "validation");
  ok(await s.con("POST", `/people/${pid}/mfa/required`, { as: "admin", body: { required: true } }));
  let login = await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } });
  ok(login);
  assert.deepEqual(login.data.mfa.methods, ["email"]);
  const rec = await s.con("GET", `/people/${pid}`, { as: "admin" });
  assert.equal(rec.data.mfa.required, true); assert.equal(rec.data.mfa.required_source, "person");
  // With an authenticator app, email codes can be switched off: only the app is offered.
  await s.DB.prepare("UPDATE users SET totp_secret = 'enc' WHERE id = ?").bind(pid).run();
  ok(await s.con("POST", `/people/${pid}/mfa/email`, { as: "admin", body: { enabled: false } }));
  login = await s.call("POST", "/api/login", { host: SITE, body: { email: "player@example.com", password: "correct horse battery" } });
  assert.deepEqual(login.data.mfa.methods, ["totp"]);
  const send = await s.call("POST", "/api/mfa/email/send", { host: SITE, body: { ticket: login.data.mfa.ticket } });
  code(send, 400);
  // Your own rule is set by someone else.
  code(await s.con("POST", `/people/${s.people.admin.id}/mfa/required`, { as: "admin", body: { required: false } }), 403);
});

/* ---------- visitors ---------- */
test("security visitors: admin-host requests and sign-in attempts are aggregated per address per day, scored, filtered and exported", async () => {
  const s = await makeSite();
  await s.call("GET", "/sign-in", { ip: "192.0.2.20" });
  await s.call("GET", "/sign-in", { ip: "192.0.2.20" });
  await s.call("POST", "/api/login", { host: SITE, ip: "192.0.2.21", body: { email: "a@example.com", password: "x" } });
  await s.call("POST", "/api/login", { host: SITE, ip: "192.0.2.21", body: { email: "b@example.com", password: "x" } });
  await s.call("POST", "/api/login", { host: SITE, ip: "192.0.2.21", body: { email: "c@example.com", password: "x" } });
  await s.call("POST", "/api/login", { host: SITE, ip: "192.0.2.21", body: { email: "d@example.com", password: "x" } });
  await s.call("GET", "/", { host: SITE, ip: "192.0.2.22" }); // a player's page view is not a visitor row
  assert.equal((await s.one("SELECT count(*) AS n FROM visitors")).n, 2);
  assert.equal((await s.one("SELECT hits FROM visitors WHERE ip = '192.0.2.20'")).hits, 2);
  const v = await s.con("GET", "/security/visitors?days=7", { as: "admin" });
  ok(v);
  assert.equal(v.data.totals.ips, 2);
  const bad = v.data.items.find((x) => x.ip === "192.0.2.21");
  assert.equal(bad.accounts_tried, 4); assert.equal(bad.signin_failures, 4);
  assert.ok(bad.reasons.some((r) => /4 different accounts/.test(r)));
  assert.equal(v.data.items[0].ip, "192.0.2.21", "worst first");
  assert.equal((await s.con("GET", "/security/visitors?band=watch", { as: "admin" })).data.items.length, 1);
  assert.equal((await s.con("GET", "/security/visitors?q=192.0.2.20", { as: "admin" })).data.items.length, 1);
  const d = await s.con("GET", "/security/visitors/192.0.2.21", { as: "admin" });
  ok(d);
  assert.ok(d.data.evidence.paths.includes("/api/login"));
  assert.equal(d.data.sections[0].rows.length, 1);
  code(await s.con("GET", "/security/visitors/192.0.2.99", { as: "admin" }), 404, "not_found");
  const csv = await s.con("GET", "/security/visitors/export?format=csv", { as: "admin" });
  ok(csv);
  assert.match(csv.res.headers.get("Content-Disposition"), /attachment; filename="allplatesinallstates-visitors-/);
  assert.match(csv.data, /192\.0\.2\.21,\d+,/);
  assert.ok(await s.one("SELECT 1 FROM admin_audit WHERE action = 'visitors_export'"));
});

test("visitor scoring and CIDR matching", () => {
  const quiet = scoreVisitor({ hits: 3, refused: 0, signin_failures: 0, probe_hits: 0, rate_limited: 0, accounts: "", paths: "/\n", ua: "Mozilla/5.0" });
  assert.equal(quiet.band, "quiet");
  const hostile = scoreVisitor({ hits: 40, refused: 5, signin_failures: 30, probe_hits: 3, rate_limited: 2, accounts: "aaaa,bbbb,cccc,dddd,", paths: "/.env\n/wp-login.php\n", ua: "" });
  assert.equal(hostile.band, "hostile");
  assert.ok(hostile.reasons.length >= 4);
  assert.ok(matchesCidr("203.0.113.9", "203.0.113.0/24"));
  assert.ok(!matchesCidr("203.0.114.9", "203.0.113.0/24"));
  assert.ok(matchesCidr("::ffff:203.0.113.9", "203.0.113.9"));
  assert.ok(matchesCidr("2001:db8::5", "2001:db8::/32"));
  assert.ok(!matchesCidr("10.1.20.1", "10.1.2.0/24"));
  assert.equal(cidrProblem("0.0.0.0/0") !== null, true);
  assert.equal(cidrProblem("2001:db8::/48"), null);
});

/* ---------- alerts ---------- */
test("alerts: the test alert goes to the owner and super admins, is listed, and repeats are throttled", async () => {
  const s = await makeSite();
  code(await s.con("POST", "/alerts/test", { as: "admin" }), 403, "forbidden");
  const t = await s.con("POST", "/alerts/test", { as: "superadmin" });
  ok(t);
  assert.equal(t.data.alert.status, "sent");
  assert.equal(t.data.alert.to, "owner@example.com, superadmin@example.com");
  assert.equal(s.mail.length, 2);
  const list = await s.con("GET", "/alerts", { as: "admin" });
  ok(list);
  assert.equal(list.data.items[0].event, "test");
  assert.match(list.data.routing.throttle, /10 minutes/);
  // Two settings changes on the same key within the throttle: one email, one throttled row.
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { visitor_days: 60 } } }));
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { visitor_days: 90 } } }));
  const rows = (await s.DB.prepare("SELECT status, suppressed FROM security_alerts WHERE event = 'settings_change' ORDER BY id").all()).results;
  assert.deepEqual(rows.map((r) => r.status), ["sent", "throttled"]);
  assert.equal(rows[0].suppressed, 1);
  assert.equal((await s.con("GET", "/alerts?status=throttled", { as: "admin" })).data.items.length, 1);
  // Failed delivery is reported, not hidden.
  s.env.EMAIL.fail = true;
  const f = await s.con("POST", "/alerts/test", { as: "owner" });
  code(f, 502, "delivery_failed");
  assert.equal(f.data.alert.status, "failed");
});

/* ---------- audit: chain, verify, revert, export ---------- */
test("audit chain: verify is intact, survives account deletion's anonymising, and catches edits and removals", async () => {
  const s = await makeSite();
  // A row written before the chain existed, and rows written by other modules in batches.
  await s.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason) VALUES (1, 1, 'owner@example.com', 'rename_player', 'account', '5', 'old row')").run();
  ok(await s.con("POST", "/invitations", { as: "owner", body: { email: "newbie@example.com", role: "assistant_admin", send_email: false } }).then((r) => ({ ...r, status: r.status === 201 ? 200 : r.status })));
  ok(await s.con("POST", `/people/${s.people.player.id}/status`, { as: "admin", body: { status: "hidden", reason: "mean name, reported by player2@example.com" } }));
  let v = await s.con("GET", "/audit/verify", { as: "assistant" });
  ok(v);
  assert.equal(v.data.intact, true, v.data.message);
  assert.ok(v.data.checked >= 3);
  assert.equal((await s.con("GET", "/audit", { as: "assistant" })).data.chained, true);
  // Deleting player2's account rewrites their email in old rows: still intact.
  ok(await s.con("DELETE", `/people/${s.people.player2.id}`, { as: "owner" }));
  v = await s.con("GET", "/audit/verify", { as: "owner" });
  assert.equal(v.data.intact, true, v.data.message);
  // Tampering with a row's text breaks it there.
  const victim = await s.one("SELECT id FROM admin_audit WHERE action = 'hide_from_leaderboards'");
  await s.DB.prepare("UPDATE admin_audit SET reason = 'nothing to see' WHERE id = ?").bind(victim.id).run();
  v = await s.con("GET", "/audit/verify", { as: "owner" });
  assert.equal(v.data.intact, false); assert.equal(v.data.break_at, victim.id);
  assert.match(v.data.message, /changed/);
  // Removing a row breaks the next one.
  const s2 = await makeSite();
  for (const d of [40, 50, 60]) await s2.con("PATCH", "/settings", { as: "owner", body: { values: { visitor_days: d } } });
  const mid = (await s2.DB.prepare("SELECT id FROM admin_audit ORDER BY id").all()).results[1].id;
  await s2.DB.prepare("DELETE FROM admin_audit WHERE id = ?").bind(mid).run();
  v = await s2.con("GET", "/audit/verify", { as: "owner" });
  assert.equal(v.data.intact, false); assert.match(v.data.message, /removed/);
});

test("audit revert: needs audit.revert, re-checks tiers and lockouts, undoes once, and is itself audited", async () => {
  const s = await makeSite();
  const pid = s.people.player.id;
  ok(await s.con("POST", `/people/${pid}/status`, { as: "admin", body: { status: "suspended", reason: "spam" } }));
  const e = await s.one("SELECT id FROM admin_audit WHERE action = 'suspend_account'");
  let list = await s.con("GET", "/audit", { as: "admin" });
  assert.equal(list.data.can_revert, false);
  assert.equal(list.data.items.find((x) => x.id === String(e.id)).revertible, true);
  code(await s.con("POST", `/audit/${e.id}/revert`, { as: "admin" }), 403, "forbidden");
  const r = await s.con("POST", `/audit/${e.id}/revert`, { as: "superadmin" });
  ok(r);
  assert.match(r.data.note, /active/);
  assert.equal((await s.one("SELECT suspended_at FROM users WHERE id = ?", pid)).suspended_at, null);
  code(await s.con("POST", `/audit/${e.id}/revert`, { as: "superadmin" }), 409, "conflict");
  const entry = await s.con("GET", `/audit/${e.id}`, { as: "owner" });
  assert.ok(entry.data.entry.reverted_at); assert.equal(entry.data.entry.revertible, false);
  assert.ok(await s.one("SELECT 1 FROM admin_audit WHERE action = 'audit_revert'"));
  // A role change on a super admin can't be reverted by another super admin.
  ok(await s.con("POST", `/people/${s.people.admin.id}/roles`, { as: "owner", body: { role_ids: ["superadmin"] } }));
  const roleEntry = await s.one("SELECT id FROM admin_audit WHERE action = 'set_role'");
  code(await s.con("POST", `/audit/${roleEntry.id}/revert`, { as: "superadmin" }), 403, "forbidden");
  assert.equal((await s.one("SELECT reverted_at FROM admin_audit WHERE id = ?", roleEntry.id)).reverted_at, null, "claim released");
  ok(await s.con("POST", `/audit/${roleEntry.id}/revert`, { as: "owner" }));
  assert.equal((await s.one("SELECT role FROM roles WHERE email = 'admin@example.com'")).role, "admin");
  // Reverting a settings change goes through the same lockout guard.
  ok(await s.con("POST", "/ips", { as: "owner", body: { ip_or_cidr: "203.0.113.10" } }).then((x) => ({ ...x, status: 200 })));
  ok(await s.con("PATCH", "/settings", { as: "owner", body: { values: { admin_allowlist: true } } }));
  const del = await s.one("SELECT id FROM admin_audit WHERE action = 'ip_allow_add'");
  code(await s.con("POST", `/audit/${del.id}/revert`, { as: "owner" }), 409, "self_lockout");
  const st = await s.one("SELECT id FROM admin_audit WHERE action = 'settings_change' ORDER BY id DESC");
  ok(await s.con("POST", `/audit/${st.id}/revert`, { as: "owner" }));
  assert.equal((await s.con("GET", "/settings", { as: "owner" })).data.items.find((i) => i.key === "admin_allowlist").value, false);
  // Deny add → revert unblocks.
  const d = await s.con("POST", "/deny", { as: "owner", body: { ip_or_cidr: "192.0.2.200" } });
  const dEntry = await s.one("SELECT id FROM admin_audit WHERE action = 'deny_add'");
  ok(await s.con("POST", `/audit/${dEntry.id}/revert`, { as: "owner" }));
  assert.equal(await s.one("SELECT id FROM denied_ips WHERE id = ?", Number(d.data.id)), null);
  // Not every entry can be reverted.
  const exp = await s.con("POST", "/exports", { as: "owner", body: { section: "people", format: "csv", rows: 3 } });
  ok(exp);
  const x = await s.one("SELECT id FROM admin_audit WHERE action = 'export'");
  code(await s.con("POST", `/audit/${x.id}/revert`, { as: "owner" }), 400, "validation");
});

test("audit export: CSV for admins and above, filtered, formulas neutralised, and audited", async () => {
  const s = await makeSite();
  ok(await s.con("POST", `/people/${s.people.player.id}/status`, { as: "admin", body: { status: "hidden", reason: "=HYPERLINK(\"x\")" } }));
  code(await s.con("GET", "/audit/export?format=csv", { as: "assistant" }), 403, "forbidden");
  const r = await s.con("GET", "/audit/export?format=csv&category=people", { as: "admin" });
  ok(r);
  assert.match(r.res.headers.get("Content-Type"), /text\/csv/);
  assert.match(r.data, /hide_from_leaderboards/);
  assert.match(r.data, /"'=HYPERLINK\(""x""\)"/);
  assert.ok(!/settings_change/.test(r.data));
  assert.ok(await s.one("SELECT 1 FROM admin_audit WHERE action = 'audit_export'"));
});

/* ---------- roles, overview, sessions ---------- */
test("roles carry their rank; overview posture and queue reflect the security set-up; sessions show addresses", async () => {
  const s = await makeSite();
  const r = await s.con("GET", "/roles", { as: "assistant" });
  assert.deepEqual(r.data.items.map((x) => x.rank), [1, 2, 3, 4, 5]);
  const rec = await s.con("GET", `/people/${s.people.assistant.id}`, { as: "admin" });
  assert.ok(rec.data.access.role_options.every((o) => typeof o.rank === "number"));
  await s.con("GET", "/overview", { as: "superadmin" }); // notes the super admin's browser
  const o = await s.con("GET", "/overview", { as: "owner" });
  ok(o);
  assert.ok(o.data.posture.some((p) => /answers any address/.test(p.title)));
  assert.ok(o.data.queue.some((q) => /Browsers waiting/.test(q.label)));
  const b = await s.con("GET", "/bootstrap", { as: "owner" });
  assert.equal(b.data.counts.devices, 4, "assistant, admin, super admin and owner browsers are pending");
  const sess = await s.con("GET", "/sessions", { as: "admin" });
  assert.ok(sess.data.items.every((x) => /^198\.51\.100\./.test(x.ip)));
  // Assistant admins see the overview without the security-only queue items.
  const a = await s.con("GET", "/overview", { as: "assistant" });
  assert.ok(!a.data.queue.some((q) => /Browsers waiting/.test(q.label)));
});

test("console writes still need the console header and the admin host", async () => {
  const s = await makeSite();
  const r = await s.call("PATCH", "/api/console/settings", { as: "owner", body: { values: { visitor_days: 40 } }, headers: { "X-Requested-With": "nope" } });
  assert.equal(r.status, 403);
  assert.equal((await s.call("GET", "/api/console/settings", { as: "owner", host: SITE })).status, 404);
});
