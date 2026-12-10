// The console's security sections (Console kit contract, /api/console/*): Settings,
// Security (visitors), IP allowlist, Deny list, Country rule, Devices and Security alerts.
// routeSecurity() answers the paths it owns and returns null for everything else.
//
// Self-lockout: no write here may cut off the address or browser the acting staff member
// is using right now. Such a write is refused (409, code "self_lockout") with a sentence
// saying what to do first, as on the owner's employees portal.
import { ROLE_LABEL, rank } from "./roles.js";
import { cidrProblem, matchesCidr } from "./ip.js";
import {
  SETTINGS, SETTING_GROUPS, getSettings, checkSetting, putSettings, allowRows, denyRows, allowEntryFor, denyEntryFor, forget,
  scoreVisitor, raiseAlert, alertRecipients, deviceAllowed, realCountry, DAY,
} from "./security.js";
import { fail, json, iso, personRef, mask, need, audit, limitOf, cursorOf, text, HEADERS } from "./console_shared.js";

const lockout = (sentence) => fail(409, "self_lockout", sentence);
const num = (v) => (v === "" || v == null ? null : Number(v));

// 'YYYY-MM-DD' (the kit's date control) or an ISO time → ms at the end of that day (UTC); '' / null → null.
function expiryOf(v, field = "expires_at") {
  if (v === "" || v == null) return null;
  const s = String(v);
  const t = /^\d{4}-\d{2}-\d{2}$/.test(s) ? Date.parse(`${s}T23:59:59.999Z`) : Date.parse(s);
  if (!Number.isFinite(t)) fail(400, "validation", "That expiry is not a date.", { field });
  if (t <= Date.now()) fail(400, "validation", "Pick an expiry date in the future, or leave it blank.", { field });
  return t;
}

async function roleOfId(env, id) {
  const r = await env.DB.prepare("SELECT u.id, u.email, p.handle, CASE WHEN u.verified_at IS NOT NULL THEN r.role END AS role FROM users u LEFT JOIN roles r ON r.email = u.email LEFT JOIN profiles p ON p.user_id = u.id WHERE u.id = ?").bind(id).first();
  return r ? { ...r, role: r.role || "member" } : null;
}
// Something tied to a person is managed by a higher tier, or by that person.
function mayActOn(c, who, what) {
  if (!who || who.id === c.admin.id) return;
  if (rank(who.role) <= rank(c.admin.role)) fail(403, "forbidden", `${what} belongs to ${ROLE_LABEL[who.role]} ${who.handle || (c.full ? who.email : mask(who.email))}, so only a higher tier can change it.`);
}
const who = (c, id, email, handle) => personRef(id, c.full ? email : mask(email), handle);

/* ------------------------------------------------------------------ */
export async function routeSecurity(c, path, M) {
  let p;
  const m = (re) => re.exec(path);
  if (path === "/settings") { if (M === "GET") return settingsGet(c); if (M === "PATCH") return settingsPatch(c); }
  if (path === "/security/visitors" && M === "GET") return visitors(c);
  if (path === "/security/visitors/export" && M === "GET") return visitorsExport(c);
  if ((p = m(/^\/security\/visitors\/([^/]{2,80})$/)) && M === "GET") return visitorOne(c, decodeURIComponent(p[1]));
  if (path === "/ips") { if (M === "GET") return ipsList(c); if (M === "POST") return ipAdd(c); }
  if ((p = m(/^\/ips\/(\d+)$/))) { if (M === "PATCH") return ipEdit(c, +p[1]); if (M === "DELETE") return ipRemove(c, +p[1]); }
  if (path === "/deny") { if (M === "GET") return denyList(c); if (M === "POST") return denyAdd(c); }
  if ((p = m(/^\/deny\/(\d+)$/)) && M === "PATCH") return denyEdit(c, +p[1]);
  if ((p = m(/^\/deny\/(\d+)\/unblock$/)) && M === "POST") return denyRemove(c, +p[1]);
  if (path === "/country-rule") { if (M === "GET") return countryGet(c); if (M === "PUT") return countryPut(c); }
  if (path === "/devices" && M === "GET") return devicesList(c);
  if ((p = m(/^\/devices\/([A-Za-z0-9_-]{8,64})$/))) {
    if (M === "GET") return deviceGet(c, p[1]);
    if (M === "PATCH") return deviceRename(c, p[1]);
    if (M === "DELETE") return deviceRevoke(c, p[1]);
  }
  if ((p = m(/^\/devices\/([A-Za-z0-9_-]{8,64})\/(approve|block|unblock)$/)) && M === "POST") return deviceAction(c, p[1], p[2]);
  if (path === "/alerts" && M === "GET") return alertsList(c);
  if (path === "/alerts/test" && M === "POST") return alertsTest(c);
  return null;
}

/* ------------------------------------------------------------------ *
 * Settings
 * ------------------------------------------------------------------ */
function settingsItems(c, values) {
  const manage = c.caps.includes("settings.manage");
  const items = [];
  for (const [key, spec] of Object.entries(SETTINGS)) {
    if (spec.hidden) continue;
    const it = { key, group: spec.group, label: spec.label, type: spec.type, value: values[key], editable: manage, default: spec.dflt, description: spec.description };
    if (spec.type === "int") Object.assign(it, { min: spec.min, max: spec.max, unit: spec.unit });
    if (spec.danger) it.danger = true;
    if (spec.confirm) it.confirm = spec.confirm;
    items.push(it);
  }
  items.push({ key: "alerts_from", group: "alerts", label: "Alerts are sent from", type: "readonly", value: c.env.EMAIL_FROM || "—", editable: false, description: "The site's sending address (EMAIL_FROM in wrangler.toml)." });
  return items;
}
async function settingsGet(c) {
  need(c, "settings.view");
  const values = await getSettings(c.env);
  const to = await alertRecipients(c.env);
  const items = settingsItems(c, values);
  items.push({ key: "alerts_to", group: "alerts", label: "Alerts are sent to", type: "readonly", editable: false,
    value: to.length ? to.map((e) => (c.full ? e : mask(e))).join(", ") : "Nobody yet: no owner or super admin has a confirmed account", description: "The owner and every super admin with a confirmed account." });
  return json({ groups: SETTING_GROUPS, items, save: "group" });
}

const shown = (key, v) => (SETTINGS[key].type === "bool" ? (v ? "on" : "off") : `${v}${SETTINGS[key].unit ? ` ${SETTINGS[key].unit}` : ""}`);

/** Refuse settings that would cut off the person saving them. */
async function settingsLockout(c, next) {
  if (next.admin_allowlist && !allowEntryFor(await allowRows(c.env), c.ip)) {
    lockout(`Turning this on would refuse your own next request: no IP allowlist entry of tier 1 or 2 covers your address (${c.ip || "unknown"}). Add it on the IP allowlist first.`);
  }
  if (next.device_approval && !(await deviceAllowed(c.req, c.env, c.device))) {
    lockout("Turning this on would refuse your own next sign-in: the browser you are using isn't approved. Approve it under Devices first (it is marked \"this device\").");
  }
  if (next.staff_mfa_required) {
    const u = await c.env.DB.prepare("SELECT totp_secret, (SELECT count(*) FROM passkeys WHERE user_id = users.id) AS pk FROM users WHERE id = ?").bind(c.admin.id).first();
    if (!u.totp_secret && !u.pk) lockout("Turning this on would shut you out of the console: you have no passkey or authenticator app. Add one in the app under More → Security first.");
  }
}

export async function applySettings(c, changes, { verb = "Changed" } = {}) {
  const cur = await getSettings(c.env);
  const changed = Object.keys(changes).filter((k) => changes[k] !== cur[k]);
  if (!changed.length) return { changed: [], warnings: [] };
  const next = { ...cur, ...changes };
  await settingsLockout(c, next);
  const before = Object.fromEntries(changed.map((k) => [k, cur[k]]));
  await putSettings(c.env, Object.fromEntries(changed.map((k) => [k, changes[k]])), c.admin.id);
  await audit(c, { action: "settings_change", targetType: "settings", target: changed.join(","),
    reason: `${verb} ${changed.map((k) => `${SETTINGS[k].label}: ${shown(k, cur[k])} → ${shown(k, changes[k])}`).join("; ")}`,
    undo: { kind: "settings", payload: { before } } });
  const warnings = [];
  if (changes.admin_allowlist && !cur.admin_allowlist) {
    const n = (await allowRows(c.env)).filter((r) => r.tier >= 1 && (!r.expires_at || r.expires_at > c.now)).length;
    warnings.push(`Only ${n} allowlist entr${n === 1 ? "y" : "ies"} can reach the admin console now. Everyone else is refused, including the sign-in page.`);
  }
  if (changes.device_approval && !cur.device_approval) {
    const n = (await c.env.DB.prepare("SELECT count(*) AS n FROM admin_devices WHERE status = 'approved'").first()).n;
    warnings.push(`${n} approved device${n === 1 ? "" : "s"}. Staff on any other browser are refused at sign-in until someone approves it.`);
  }
  return { changed, warnings };
}

async function settingsPatch(c) {
  need(c, "settings.manage");
  const values = c.body?.values && typeof c.body.values === "object" ? c.body.values : c.body || {};
  const clean = {};
  for (const [k, v] of Object.entries(values)) {
    if (k === "alerts_from" || k === "alerts_to") continue;
    const r = checkSetting(k, v);
    if (r.error) fail(400, "validation", r.error, { field: k });
    clean[k] = r.value;
  }
  if (!Object.keys(clean).length) fail(400, "validation", "Nothing to save.");
  const { changed, warnings } = await applySettings(c, clean);
  const items = settingsItems(c, await getSettings(c.env)).filter((i) => changed.includes(i.key));
  return json({ items, changed, warnings });
}

/* ------------------------------------------------------------------ *
 * Security: visitors (admin host requests and sign-in attempts)
 * ------------------------------------------------------------------ */
const WINDOWS = [1, 7, 14, 30];
async function visitorRows(c, days, ipOnly = null) {
  const since = days ? new Date(c.now - (days - 1) * DAY).toISOString().slice(0, 10) : "0000";
  const { results } = await c.env.DB.prepare(
    `SELECT ip, min(first_seen) AS first_seen, max(last_seen) AS last_seen, sum(hits) AS hits, sum(refused) AS refused, sum(admin_hits) AS admin_hits,
            sum(signin_attempts) AS signin_attempts, sum(signin_failures) AS signin_failures, sum(rate_limited) AS rate_limited, sum(probe_hits) AS probe_hits,
            group_concat(accounts, '') AS accounts, group_concat(paths, '') AS paths, max(country) AS country, max(region) AS region, max(city) AS city,
            max(asn) AS asn, max(as_org) AS as_org, max(ua) AS ua, max(user_id) AS user_id, count(*) AS days,
            (SELECT decision FROM visitors w WHERE w.ip = v.ip ORDER BY w.last_seen DESC LIMIT 1) AS decision
       FROM visitors v WHERE day >= ?1 AND (?2 IS NULL OR ip = ?2) GROUP BY ip ORDER BY last_seen DESC LIMIT 2000`
  ).bind(since, ipOnly).all();
  const [allow, deny] = [await allowRows(c.env), await denyRows(c.env)];
  const ids = [...new Set(results.map((r) => r.user_id).filter(Boolean))];
  const names = ids.length ? (await c.env.DB.prepare(`SELECT u.id, u.email, p.handle FROM users u LEFT JOIN profiles p ON p.user_id = u.id WHERE u.id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all()).results : [];
  return results.map((r) => {
    r.accounts = [...new Set((r.accounts || "").split(",").filter(Boolean))].join(",");
    r.paths = [...new Set((r.paths || "").split("\n").filter(Boolean))].join("\n");
    const sc = scoreVisitor(r);
    const d = denyEntryFor(deny, r.ip, c.now);
    const u = names.find((x) => x.id === r.user_id);
    return {
      id: r.ip, ip: r.ip, score: sc.score, band: sc.band, reasons: sc.reasons, paths: sc.paths.slice(0, 30), network: sc.network,
      country: r.country || undefined, region: r.region || undefined, city: r.city || undefined, asn: r.asn || undefined, as_org: r.as_org || undefined,
      hits: r.hits, refused: r.refused, allowed: r.hits - r.refused, probe_hits: r.probe_hits, signin_attempts: r.signin_attempts, signin_failures: r.signin_failures,
      accounts_tried: sc.accounts, first_seen: iso(r.first_seen), last_seen: iso(r.last_seen), days: r.days, user_agent: r.ua || undefined,
      decision: r.decision || undefined, on_allowlist: !!allowEntryFor(allow, r.ip, { minTier: 0 }), denied: !!d, deny_id: d ? String(d.id) : undefined,
      signed_in: !!r.user_id, person: u ? who(c, u.id, u.email, u.handle) : undefined,
    };
  });
}
function filtered(c) {
  const p = (k) => c.url.searchParams.get(k) || "";
  const raw = p("days") || "7";
  const days = raw === "all" ? null : WINDOWS.includes(Number(raw)) ? Number(raw) : 7;
  const min = { watch: 20, suspicious: 50, hostile: 80 }[p("band")] || 0;
  const cc = p("country").toUpperCase().slice(0, 2);
  const q = p("q").trim().toLowerCase().slice(0, 120);
  return { days, keep: (v) => v.score >= min && (!cc || v.country === cc) && (!q || [v.ip, v.city, v.region, v.country, v.as_org, v.user_agent, ...v.paths].some((x) => x && String(x).toLowerCase().includes(q))) };
}
async function visitors(c) {
  need(c, "security.view");
  const { days, keep } = filtered(c);
  const all = await visitorRows(c, days);
  const items = all.filter(keep).sort((a, b) => b.score - a.score || (b.last_seen > a.last_seen ? 1 : -1));
  const limit = limitOf(c.url, 100), offset = cursorOf(c.url);
  return json({
    days: days ?? "all", windows: [...WINDOWS, "all"],
    totals: { ips: all.length, refused: all.reduce((t, v) => t + v.refused, 0), hostile: all.filter((v) => v.band === "hostile").length, countries: new Set(all.map((v) => v.country).filter(Boolean)).size },
    items: items.slice(offset, offset + limit), total: items.length, next_cursor: items.length > offset + limit ? String(offset + limit) : null,
  });
}
async function visitorOne(c, ip) {
  need(c, "security.view");
  const [v] = await visitorRows(c, null, ip);
  if (!v) fail(404, "not_found", `There is no record of ${ip}.`);
  const { results: days } = await c.env.DB.prepare("SELECT * FROM visitors WHERE ip = ? ORDER BY day DESC LIMIT 60").bind(ip).all();
  return json({
    visitor: v, evidence: { reasons: v.reasons, paths: v.paths },
    sections: [{ title: "Day by day", rows: days.map((d) => [d.day, `${d.hits} request${d.hits === 1 ? "" : "s"} (${d.refused} refused) · ${d.signin_attempts} sign-in attempt${d.signin_attempts === 1 ? "" : "s"}, ${d.signin_failures} failed · ${d.probe_hits} scanner path${d.probe_hits === 1 ? "" : "s"}${d.decision ? ` · last decision: ${d.decision}` : ""}`]) }],
  });
}
export const csvCell = (v) => {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // never a formula in a spreadsheet
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
export const csvResponse = (name, rows) => new Response(`﻿${rows.map((r) => r.map(csvCell).join(",")).join("\r\n")}\r\n`, {
  headers: { ...HEADERS, "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="${name}"` },
});
async function visitorsExport(c) {
  need(c, "security.view");
  const { days, keep } = filtered(c);
  const items = (await visitorRows(c, days)).filter(keep).sort((a, b) => b.score - a.score);
  await audit(c, { action: "visitors_export", targetType: "section", target: "security", reason: `Exported ${items.length} visitor row(s) as CSV (${days ? `${days} days` : "all time"})` });
  return csvResponse(`allplatesinallstates-visitors-${new Date(c.now).toISOString().slice(0, 10)}.csv`, [
    ["ip", "score", "band", "reasons", "country", "region", "city", "network", "hits", "refused", "sign_in_attempts", "sign_in_failures", "scanner_paths", "accounts_tried", "first_seen", "last_seen", "on_allowlist", "blocked"],
    ...items.map((v) => [v.ip, v.score, v.band, v.reasons.join("; "), v.country, v.region, v.city, v.as_org, v.hits, v.refused, v.signin_attempts, v.signin_failures, v.probe_hits, v.accounts_tried, v.first_seen, v.last_seen, v.on_allowlist ? "yes" : "no", v.denied ? "yes" : "no"]),
  ]);
}

/* ------------------------------------------------------------------ *
 * IP allowlist (admin host only)
 * ------------------------------------------------------------------ */
// Tier 1 first: the kit preselects the first tier, and tier 0 alone would not open the console.
const TIERS = [
  { value: 1, label: "Tier 1: may reach the console", description: "Passes the allowlist and the country rule." },
  { value: 2, label: "Tier 2: core staff network", description: "Also skips device approval." },
  { value: 0, label: "Tier 0: noted only", description: "Recorded with a label; does not open the console." },
];
async function allowJoined(c) {
  return (await c.env.DB.prepare(
    `SELECT a.*, u.email AS user_email, p.handle AS user_handle, cu.email AS by_email FROM allowed_ips a
       LEFT JOIN users u ON u.id = a.user_id LEFT JOIN profiles p ON p.user_id = a.user_id LEFT JOIN users cu ON cu.id = a.created_by ORDER BY a.id DESC`
  ).all()).results;
}
export const allowShape = (c, r) => ({
  id: String(r.id), ip_or_cidr: r.ip_or_cidr, label: r.label || undefined, tier: r.tier,
  person: r.user_id ? who(c, r.user_id, r.user_email, r.user_handle) : null,
  status: r.expires_at && r.expires_at <= c.now ? "expired" : "active", expires_at: iso(r.expires_at), created_at: iso(r.created_at),
  created_by: r.created_by ? who(c, r.created_by, r.by_email) : null,
});
async function ipsList(c) {
  need(c, "ips.view");
  const rows = await allowJoined(c);
  const mine = allowEntryFor(rows, c.ip);
  const s = await getSettings(c.env);
  const { results: staff } = await c.env.DB.prepare(
    "SELECT u.id, u.email, p.handle, r.role FROM roles r JOIN users u ON u.email = r.email AND u.verified_at IS NOT NULL LEFT JOIN profiles p ON p.user_id = u.id ORDER BY r.role, u.email"
  ).all();
  return json({
    items: rows.map((r) => allowShape(c, r)), your_ip: c.ip, your_entry_id: mine ? String(mine.id) : null, tiers: TIERS,
    people: staff.filter((u) => u.id === c.admin.id || rank(u.role) > rank(c.admin.role)).map((u) => who(c, u.id, u.email, u.handle)),
    can_manage: c.caps.includes("ips.manage"),
    note: `${s.admin_allowlist
      ? "Enforced: the admin console only answers addresses that a tier 1 or 2 entry covers."
      : "Not enforced yet: turn on \"Only allowlisted addresses may reach the admin console\" in Settings."} Players on the site are never affected. On this site an allowlisted address is never blocked automatically: the auto-blacklist emails an alert instead.`,
  });
}
async function allowFields(c, b, cur = null) {
  const out = {};
  if (!cur || b.ip_or_cidr !== undefined) {
    const v = String(b.ip_or_cidr ?? "").trim();
    const bad = cidrProblem(v);
    if (bad) fail(400, "validation", bad, { field: "ip_or_cidr" });
    out.ip_or_cidr = v;
  }
  if (!cur || b.tier !== undefined) {
    const t = num(b.tier ?? 1);
    if (![0, 1, 2].includes(t)) fail(400, "validation", "The tier is 0, 1 or 2.", { field: "tier" });
    out.tier = t;
  }
  if (!cur || b.label !== undefined) out.label = text(b.label, 80);
  if (!cur || b.expires_at !== undefined) out.expires_at = expiryOf(b.expires_at);
  if (!cur || b.person_id !== undefined) {
    const pid = num(b.person_id);
    if (pid != null) {
      const p = await roleOfId(c.env, pid);
      if (!p) fail(404, "not_found", `There is no account ${pid}.`, { field: "person_id" });
      if (p.role === "member") fail(400, "validation", "Only staff use the admin console, so only staff can be linked to an allowlist entry.", { field: "person_id" });
      mayActOn(c, p, "That person");
    }
    out.user_id = pid;
  }
  return out;
}
async function linked(c, row) { if (row.user_id) mayActOn(c, await roleOfId(c.env, row.user_id), "That entry"); }

/** Would the allowlist, with `rows` in place, still let this request through? */
async function allowlistLockout(c, rows, verb) {
  if (!(await getSettings(c.env)).admin_allowlist) return;
  if (!allowEntryFor(rows, c.ip, { now: c.now })) lockout(`${verb} would take away the only allowlist entry covering your address (${c.ip || "unknown"}), and the allowlist is enforced. Add the address you will use next, then come back to this one.`);
}
async function ipAdd(c) {
  need(c, "ips.manage");
  const f = await allowFields(c, c.body || {});
  const r = await c.env.DB.prepare("INSERT INTO allowed_ips (ip_or_cidr, label, tier, user_id, expires_at, created_at, created_by) VALUES (?,?,?,?,?,?,?) RETURNING id")
    .bind(f.ip_or_cidr, f.label, f.tier, f.user_id, f.expires_at, c.now, c.admin.id).first();
  forget(c.env, "allow");
  await audit(c, { action: "ip_allow_add", targetType: "ip", target: f.ip_or_cidr, reason: `Allowed ${f.ip_or_cidr} (tier ${f.tier})${f.label ? ` "${f.label}"` : ""}${f.expires_at ? ` until ${iso(f.expires_at).slice(0, 10)}` : ""}`, undo: { kind: "allow_add", payload: { id: r.id } } });
  return json({ id: String(r.id) }, 201);
}
async function ipEdit(c, id) {
  need(c, "ips.manage");
  const row = await c.env.DB.prepare("SELECT * FROM allowed_ips WHERE id = ?").bind(id).first();
  if (!row) fail(404, "not_found", `There is no allowlist entry ${id}.`);
  await linked(c, row);
  const f = await allowFields(c, c.body || {}, row);
  const next = { ...row, ...f };
  await allowlistLockout(c, (await allowRows(c.env)).map((r) => (r.id === id ? next : r)), "That change");
  const before = Object.fromEntries(Object.keys(f).map((k) => [k, row[k]]));
  await c.env.DB.prepare("UPDATE allowed_ips SET ip_or_cidr = ?, label = ?, tier = ?, user_id = ?, expires_at = ? WHERE id = ?").bind(next.ip_or_cidr, next.label, next.tier, next.user_id, next.expires_at, id).run();
  forget(c.env, "allow");
  await audit(c, { action: "ip_allow_edit", targetType: "ip", target: next.ip_or_cidr, reason: `Allowlist entry ${row.ip_or_cidr} edited: ${Object.keys(f).filter((k) => f[k] !== row[k]).map((k) => `${k} ${row[k] ?? "—"} → ${f[k] ?? "—"}`).join(", ") || "no change"}`, undo: { kind: "allow_edit", payload: { id, before } } });
  return json({});
}
async function ipRemove(c, id) {
  need(c, "ips.manage");
  const row = await c.env.DB.prepare("SELECT * FROM allowed_ips WHERE id = ?").bind(id).first();
  if (!row) fail(404, "not_found", `There is no allowlist entry ${id}.`);
  await linked(c, row);
  await allowlistLockout(c, (await allowRows(c.env)).filter((r) => r.id !== id), "Removing that entry");
  await c.env.DB.prepare("DELETE FROM allowed_ips WHERE id = ?").bind(id).run();
  forget(c.env, "allow");
  await audit(c, { action: "ip_allow_remove", targetType: "ip", target: row.ip_or_cidr, reason: `Removed ${row.ip_or_cidr} from the allowlist${row.label ? ` ("${row.label}")` : ""}`, undo: { kind: "allow_remove", payload: { row } } });
  return json({});
}

/* ------------------------------------------------------------------ *
 * Deny list (admin host + every API write on the site)
 * ------------------------------------------------------------------ */
const denyShape = (c, r) => {
  let ev = null;
  try { ev = r.evidence ? JSON.parse(r.evidence) : null; } catch { ev = null; }
  return {
    id: String(r.id), ip_or_cidr: r.ip_or_cidr, source: r.source === "auto" ? "auto" : "manual", reason: r.reason || undefined, trigger: r.trigger_kind || undefined,
    evidence: Array.isArray(ev) ? ev : undefined, was_allowlisted: !!r.was_allowlisted, sessions_killed: r.sessions_killed || 0,
    created_at: iso(r.created_at), created_by: r.created_by ? who(c, r.created_by, r.by_email) : null, expires_at: iso(r.expires_at),
    live: !r.expires_at || r.expires_at > c.now,
  };
};
async function denyList(c) {
  need(c, "ips.view");
  const { results } = await c.env.DB.prepare("SELECT d.*, u.email AS by_email FROM denied_ips d LEFT JOIN users u ON u.id = d.created_by WHERE d.expires_at IS NULL OR d.expires_at > ? ORDER BY d.id DESC").bind(c.now).all();
  return json({ items: results.map((r) => denyShape(c, r)), your_ip: c.ip, can_manage: c.caps.includes("ips.manage") });
}
function denyCoversMe(c, cidr) {
  if (c.ip && matchesCidr(c.ip, cidr)) lockout(`${cidr} covers the address you are using now (${c.ip}). Blocking it would cut you off.`);
}
/** End players' sessions signed in from a blocked address (staff are refused at the gate instead). */
async function endSessionsFrom(c, cidr) {
  const { results } = await c.env.DB.prepare("SELECT s.token_hash, s.ip FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN roles r ON r.email = u.email WHERE s.ip IS NOT NULL AND s.expires_at > ? AND r.role IS NULL").bind(c.now).all();
  const hit = results.filter((s) => matchesCidr(s.ip, cidr));
  if (hit.length) await c.env.DB.batch(hit.map((s) => c.env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(s.token_hash)));
  return hit.length;
}
async function denyAdd(c) {
  need(c, "ips.manage");
  const b = c.body || {};
  const cidr = String(b.ip_or_cidr ?? "").trim();
  const bad = cidrProblem(cidr);
  if (bad) fail(400, "validation", bad, { field: "ip_or_cidr" });
  denyCoversMe(c, cidr);
  const reason = text(b.reason, 300);
  const exp = expiryOf(b.expires_at);
  const was = (await allowRows(c.env)).some((r) => matchesCidr(r.ip_or_cidr.split("/")[0], cidr) || matchesCidr(cidr.split("/")[0], r.ip_or_cidr));
  const killed = await endSessionsFrom(c, cidr);
  const r = await c.env.DB.prepare("INSERT INTO denied_ips (ip_or_cidr, source, reason, expires_at, created_at, created_by, was_allowlisted, sessions_killed) VALUES (?, 'manual', ?, ?, ?, ?, ?, ?) RETURNING id")
    .bind(cidr, reason, exp, c.now, c.admin.id, was ? 1 : 0, killed).first();
  forget(c.env, "deny");
  await audit(c, { action: "deny_add", targetType: "ip", target: cidr, reason: `Blocked ${cidr}${reason ? `: ${reason}` : ""}${exp ? ` until ${iso(exp).slice(0, 10)}` : " (permanent)"}${killed ? `; ${killed} session(s) ended` : ""}`, undo: { kind: "deny_add", payload: { id: r.id } } });
  return json({ id: String(r.id), sessions_killed: killed }, 201);
}
async function denyEdit(c, id) {
  need(c, "ips.manage");
  const row = await c.env.DB.prepare("SELECT * FROM denied_ips WHERE id = ?").bind(id).first();
  if (!row) fail(404, "not_found", `There is no deny-list entry ${id}.`);
  const b = c.body || {};
  const reason = b.reason !== undefined ? text(b.reason, 300) : row.reason;
  const exp = b.expires_at !== undefined ? expiryOf(b.expires_at) : row.expires_at;
  await c.env.DB.prepare("UPDATE denied_ips SET reason = ?, expires_at = ? WHERE id = ?").bind(reason, exp, id).run();
  forget(c.env, "deny");
  await audit(c, { action: "deny_edit", targetType: "ip", target: row.ip_or_cidr, reason: `Deny-list entry ${row.ip_or_cidr} edited: expires ${row.expires_at ? iso(row.expires_at).slice(0, 10) : "never"} → ${exp ? iso(exp).slice(0, 10) : "never"}${reason !== row.reason ? "; reason changed" : ""}`,
    undo: { kind: "deny_edit", payload: { id, before: { reason: row.reason, expires_at: row.expires_at } } } });
  return json({});
}
async function denyRemove(c, id) {
  need(c, "ips.manage");
  const row = await c.env.DB.prepare("SELECT * FROM denied_ips WHERE id = ?").bind(id).first();
  if (!row) fail(404, "not_found", `There is no deny-list entry ${id}.`);
  await c.env.DB.prepare("DELETE FROM denied_ips WHERE id = ?").bind(id).run();
  forget(c.env, "deny");
  await audit(c, { action: "deny_remove", targetType: "ip", target: row.ip_or_cidr, reason: `Unblocked ${row.ip_or_cidr} (${row.source === "auto" ? "automatic" : "manual"} entry)`, undo: { kind: "deny_remove", payload: { row } } });
  // Automatic blocks never take an address off the allowlist here, so there is nothing to put back.
  return json({ readded: false });
}

/* ------------------------------------------------------------------ *
 * Country rule (admin host only)
 * ------------------------------------------------------------------ */
async function countryGet(c) {
  need(c, "ips.view");
  const s = await getSettings(c.env);
  return json({
    mode: s.country_mode, countries: s.country_list, modes: ["off", "allow", "deny"],
    presets: [
      { label: "United States only", mode: "allow", countries: ["US"] },
      { label: "US and Canada", mode: "allow", countries: ["US", "CA"] },
      { label: "No rule", mode: "off", countries: [] },
    ],
    notes: [
      "Covers the admin console only. Players can use the site and the app from anywhere.",
      "Never applies to an address on the IP allowlist (tier 1 or 2).",
      "An unknown country (XX, Tor, or none reported) is never blocked.",
      "An empty list is no rule.",
    ],
    your_country: realCountry(c.country), can_manage: c.caps.includes("ips.manage"),
  });
}
export async function applyCountry(c, mode, list, verb = "Set") {
  const s = await getSettings(c.env);
  const mine = realCountry(c.country);
  const refusesMe = mine && list.length && ((mode === "allow" && !list.includes(mine)) || (mode === "deny" && list.includes(mine)));
  if (refusesMe && !allowEntryFor(await allowRows(c.env), c.ip)) {
    lockout(mode === "allow"
      ? `Saving this would refuse your own next request: you are connecting from ${mine}, which is not on the list. Add ${mine}, or put your address on the IP allowlist first.`
      : `Saving this would refuse your own next request: you are connecting from ${mine}, which is on the list you are blocking. Remove it, or put your address on the IP allowlist first.`);
  }
  const before = { mode: s.country_mode, list: s.country_list };
  await putSettings(c.env, { country_mode: mode, country_list: list }, c.admin.id);
  const desc = (m, l) => (m === "off" || !l.length ? "no rule" : `${m === "allow" ? "only" : "block"} ${l.join(", ")}`);
  await audit(c, { action: "country_rule", targetType: "settings", target: "country_rule", reason: `${verb} the country rule: ${desc(before.mode, before.list)} → ${desc(mode, list)}`, undo: { kind: "country", payload: { before } } });
}
async function countryPut(c) {
  need(c, "ips.manage");
  const b = c.body || {};
  const mode = String(b.mode ?? "");
  if (!["off", "allow", "deny"].includes(mode)) fail(400, "validation", "The country rule is off, allow or deny.", { field: "mode" });
  if (!Array.isArray(b.countries ?? [])) fail(400, "validation", "Countries are a list of two-letter codes.", { field: "countries" });
  const list = [...new Set((b.countries ?? []).map((x) => String(x).trim().toUpperCase()))];
  const badCode = list.find((x) => !/^[A-Z]{2}$/.test(x) || x === "XX");
  if (badCode) fail(400, "validation", `"${badCode}" is not a two-letter country code.`, { field: "countries" });
  if (list.length > 250) fail(400, "validation", "That is more countries than there are.", { field: "countries" });
  await applyCountry(c, mode, mode === "off" ? [] : list);
  const s = await getSettings(c.env);
  return json({ mode: s.country_mode, countries: s.country_list });
}

/* ------------------------------------------------------------------ *
 * Devices (browsers that signed in to the admin host)
 * ------------------------------------------------------------------ */
const DEVICE_SELECT = `SELECT d.*, u.email AS user_email, p.handle AS user_handle, CASE WHEN u.verified_at IS NOT NULL THEN r.role END AS user_role, a.email AS approver_email
  FROM admin_devices d LEFT JOIN users u ON u.id = d.user_id LEFT JOIN profiles p ON p.user_id = d.user_id LEFT JOIN roles r ON r.email = u.email LEFT JOIN users a ON a.id = d.approved_by`;
export const deviceShape = (c, d) => ({
  id: d.id, label: d.label || undefined, person: d.user_id ? who(c, d.user_id, d.user_email, d.user_handle) : null, status: d.status,
  browser: d.browser || undefined, os: d.os || undefined, ip: d.ip || undefined, city: d.city || undefined, country: d.country || undefined,
  first_seen: iso(d.first_seen), last_seen: iso(d.last_seen), approved_by: d.approved_by ? who(c, d.approved_by, d.approver_email) : null,
  sign_ins: d.sign_ins, reason: d.status === "blocked" ? d.blocked_reason || undefined : undefined, current: d.id === c.device?.id,
});
async function devicesList(c) {
  need(c, "devices.view");
  const u = c.url.searchParams;
  const status = ["approved", "pending", "blocked", "revoked"].includes(u.get("status")) ? u.get("status") : null;
  const q = (u.get("q") || "").trim().slice(0, 120) || null;
  const person = Number(u.get("person")) || null;
  const limit = limitOf(c.url), offset = cursorOf(c.url);
  const { results } = await c.env.DB.prepare(
    `${DEVICE_SELECT} WHERE (?1 IS NULL OR d.status = ?1) AND (?2 IS NULL OR d.user_id = ?2)
       AND (?3 IS NULL OR d.label LIKE '%' || ?3 || '%' OR d.ip LIKE '%' || ?3 || '%' OR d.city LIKE '%' || ?3 || '%' OR d.id LIKE ?3 || '%' OR p.handle LIKE '%' || ?3 || '%' ${c.full ? "OR u.email LIKE '%' || ?3 || '%'" : ""})
     ORDER BY d.status = 'pending' DESC, d.last_seen DESC LIMIT ?4 OFFSET ?5`
  ).bind(status, person, q, limit + 1, offset).all();
  const n = await c.env.DB.prepare("SELECT sum(status = 'pending') AS pending, sum(status = 'approved') AS approved, sum(status = 'blocked') AS blocked FROM admin_devices").first();
  return json({
    items: results.slice(0, limit).map((d) => deviceShape(c, d)), next_cursor: results.length > limit ? String(offset + limit) : null,
    counts: { pending: n.pending || 0, approved: n.approved || 0, blocked: n.blocked || 0 }, gating: (await getSettings(c.env)).device_approval,
  });
}
async function loadDevice(c, id) {
  const d = await c.env.DB.prepare(`${DEVICE_SELECT} WHERE d.id = ?`).bind(id).first();
  if (!d) fail(404, "not_found", "There is no such device.");
  return d;
}
const deviceOwner = (d) => (d.user_id ? { id: d.user_id, email: d.user_email, handle: d.user_handle, role: d.user_role || "member" } : null);
async function deviceGet(c, id) {
  need(c, "devices.view");
  const d = await loadDevice(c, id);
  return json({
    device: deviceShape(c, d), users: d.user_id ? [{ ...who(c, d.user_id, d.user_email, d.user_handle), sign_ins: d.sign_ins, last_seen: iso(d.last_seen) }] : [],
    sections: [{ title: "Record", rows: [["Status", d.status], ["First seen", iso(d.first_seen)], ["Last address", d.ip || "—"], ["Approved", d.approved_at ? iso(d.approved_at) : "—"], ["Block reason", d.blocked_reason || "—"]] }],
    unavailable: ["MAC address and serial numbers (browsers never expose them)"],
  });
}
async function deviceRename(c, id) {
  need(c, "devices.manage");
  const d = await loadDevice(c, id);
  mayActOn(c, deviceOwner(d), "That device");
  const label = text(c.body?.label, 60);
  if (!label) fail(400, "validation", "Give it a name (up to 60 characters).", { field: "label" });
  await c.env.DB.prepare("UPDATE admin_devices SET label = ? WHERE id = ?").bind(label, id).run();
  await audit(c, { action: "device_rename", targetType: "device", target: id, reason: `"${d.label || ""}" → "${label}"`, undo: { kind: "device", payload: { id, before: { label: d.label } } } });
  return json({ label });
}
/** While device approval is on, the browser in use must stay usable. */
async function deviceLockout(c, d, nextStatus) {
  if (d.id !== c.device?.id) return;
  if (nextStatus === "blocked") lockout("That is the browser you are using now. Blocking it would cut you off; do it from another approved device.");
  if ((await getSettings(c.env)).device_approval && nextStatus !== "approved" && !(await deviceAllowed(c.req, c.env, { status: nextStatus }))) {
    lockout("That is the browser you are using now, and device approval is on: it would be refused at once. Do it from another approved device.");
  }
}
async function deviceAction(c, id, what) {
  need(c, "devices.manage");
  const d = await loadDevice(c, id);
  mayActOn(c, deviceOwner(d), "That device");
  const before = { status: d.status, label: d.label, blocked_reason: d.blocked_reason, approved_by: d.approved_by, approved_at: d.approved_at };
  if (what === "approve") {
    if (d.status === "blocked") fail(409, "conflict", "That device is blocked. Unblock it first.");
    const label = text(c.body?.label, 60) || d.label;
    await c.env.DB.prepare("UPDATE admin_devices SET status = 'approved', label = ?, approved_by = ?, approved_at = ?, blocked_reason = NULL WHERE id = ?").bind(label, c.admin.id, c.now, id).run();
    await audit(c, { action: "device_approve", targetType: "device", target: id, reason: `Approved "${label || "device"}"${d.user_id ? ` for ${d.user_handle || d.user_email}` : ""}`, undo: { kind: "device", payload: { id, before } } });
    return json({});
  }
  if (what === "block") {
    await deviceLockout(c, d, "blocked");
    const reason = text(c.body?.reason, 200);
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE admin_devices SET status = 'blocked', blocked_reason = ? WHERE id = ?").bind(reason, id),
    ]);
    await audit(c, { action: "device_block", targetType: "device", target: id, reason: `Blocked "${d.label || "device"}"${reason ? `: ${reason}` : ""}`, undo: { kind: "device", payload: { id, before } } });
    return json({});
  }
  if (d.status !== "blocked") fail(409, "conflict", "That device isn't blocked.");
  const back = d.approved_at ? "approved" : "pending";
  await c.env.DB.prepare("UPDATE admin_devices SET status = ?, blocked_reason = NULL WHERE id = ?").bind(back, id).run();
  await audit(c, { action: "device_unblock", targetType: "device", target: id, reason: `Unblocked "${d.label || "device"}" (now ${back})`, undo: { kind: "device", payload: { id, before } } });
  return json({ status: back });
}
async function deviceRevoke(c, id) {
  need(c, "devices.manage");
  const d = await loadDevice(c, id);
  mayActOn(c, deviceOwner(d), "That device");
  if (d.status === "pending") {
    await c.env.DB.prepare("DELETE FROM admin_devices WHERE id = ?").bind(id).run();
    await audit(c, { action: "device_dismiss", targetType: "device", target: id, reason: `Dismissed a pending device ("${d.label || "device"}")` });
    return json({});
  }
  await deviceLockout(c, d, "revoked");
  await c.env.DB.prepare("UPDATE admin_devices SET status = 'revoked', approved_by = NULL, approved_at = NULL WHERE id = ?").bind(id).run();
  await audit(c, { action: "device_revoke", targetType: "device", target: id, reason: `Revoked "${d.label || "device"}"`, undo: { kind: "device", payload: { id, before: { status: d.status, approved_by: d.approved_by, approved_at: d.approved_at } } } });
  return json({});
}

/* ------------------------------------------------------------------ *
 * Security alerts
 * ------------------------------------------------------------------ */
const alertShape = (c, r) => ({
  id: String(r.id), ts: iso(r.created_at), event: r.event, subject: r.subject, to: r.to_addr ? (c.full ? r.to_addr : r.to_addr.split(", ").map(mask).join(", ")) : undefined,
  status: r.status, error: r.error || undefined, suppressed: r.suppressed || 0, ip: r.ip || undefined,
  person: r.actor_id ? who(c, r.actor_id, r.actor_label) : undefined, audit_id: r.audit_id ? String(r.audit_id) : undefined, owner_lockout: !!r.owner_lockout,
  provider: r.status === "sent" ? "Cloudflare Email Sending" : undefined,
});
async function alertsList(c) {
  need(c, "alerts.view");
  const u = c.url.searchParams;
  const status = ["sent", "throttled", "failed", "queued", "suppressed"].includes(u.get("status")) ? u.get("status") : null;
  const q = (u.get("q") || "").trim().slice(0, 120) || null;
  const limit = limitOf(c.url), offset = cursorOf(c.url);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM security_alerts WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR event LIKE '%' || ?2 || '%' OR subject LIKE '%' || ?2 || '%' OR ip LIKE '%' || ?2 || '%' OR CAST(audit_id AS TEXT) = ?2)
      ORDER BY id DESC LIMIT ?3 OFFSET ?4`
  ).bind(status, q, limit + 1, offset).all();
  const s = await getSettings(c.env);
  const to = await alertRecipients(c.env);
  return json({
    items: results.slice(0, limit).map((r) => alertShape(c, r)), next_cursor: results.length > limit ? String(offset + limit) : null,
    routing: { from: c.env.EMAIL_FROM || "—", to: to.length ? to.map((e) => (c.full ? e : mask(e))).join(", ") : "nobody yet", from_source: "default", to_source: "default",
      throttle: `one email per event and subject per ${s.alerts_throttle_minutes} minute${s.alerts_throttle_minutes === 1 ? "" : "s"}${s.alerts_enabled ? "" : " (emailing is off in Settings)"}` },
    configured: !!c.env.EMAIL,
  });
}
async function alertsTest(c) {
  need(c, "alerts.test");
  const out = await raiseAlert(c.env, { event: "test", key: String(c.admin.id), force: true, ip: c.ip, actorId: c.admin.id, actorLabel: c.admin.email,
    subject: "Test alert: security alerts are working", lines: [`Sent from the admin console by ${c.admin.email}. Nothing is wrong.`] });
  await audit(c, { action: "alert_test", targetType: "alert", target: out.id, reason: `Test security alert: ${out.status}${out.error ? ` (${out.error})` : ""}`, outcome: out.status === "sent" ? "success" : "failure", alert: false });
  const row = await c.env.DB.prepare("SELECT * FROM security_alerts WHERE id = ?").bind(out.id).first();
  if (out.status !== "sent") fail(502, "delivery_failed", `The test alert did not go out: ${out.error || out.status}`, { alert: alertShape(c, row) });
  return json({ alert: alertShape(c, row) });
}

/* ------------------------------------------------------------------ *
 * Undo for the audit log's Revert (called by console_api.js revert)
 * Each returns a short note, and throws a ConsoleError when it can't be undone safely.
 * ------------------------------------------------------------------ */
export const UNDO = {
  async settings(c, p) {
    need(c, "settings.manage");
    const vals = Object.fromEntries(Object.entries(p.before || {}).filter(([k]) => SETTINGS[k] && !SETTINGS[k].hidden));
    const { changed } = await applySettings(c, vals, { verb: "Reverted" });
    return changed.length ? `settings put back (${changed.map((k) => SETTINGS[k].label).join(", ")})` : "settings already matched";
  },
  async country(c, p) {
    need(c, "ips.manage");
    await applyCountry(c, p.before.mode, p.before.list, "Reverted");
    return "country rule put back";
  },
  async allow_add(c, p) {
    need(c, "ips.manage");
    const row = await c.env.DB.prepare("SELECT * FROM allowed_ips WHERE id = ?").bind(p.id).first();
    if (!row) fail(409, "conflict", "That allowlist entry is already gone.");
    await linked(c, row);
    await allowlistLockout(c, (await allowRows(c.env)).filter((r) => r.id !== p.id), "Reverting that");
    await c.env.DB.prepare("DELETE FROM allowed_ips WHERE id = ?").bind(p.id).run();
    forget(c.env, "allow");
    return `${row.ip_or_cidr} taken off the allowlist`;
  },
  async allow_remove(c, p) {
    need(c, "ips.manage");
    const r = p.row;
    if (r.user_id) await linked(c, r);
    await c.env.DB.prepare("INSERT INTO allowed_ips (ip_or_cidr, label, tier, user_id, expires_at, created_at, created_by) VALUES (?,?,?,?,?,?,?)")
      .bind(r.ip_or_cidr, r.label ?? null, r.tier ?? 1, r.user_id ?? null, r.expires_at ?? null, r.created_at ?? c.now, r.created_by ?? null).run();
    forget(c.env, "allow");
    return `${r.ip_or_cidr} back on the allowlist`;
  },
  async allow_edit(c, p) {
    need(c, "ips.manage");
    const row = await c.env.DB.prepare("SELECT * FROM allowed_ips WHERE id = ?").bind(p.id).first();
    if (!row) fail(409, "conflict", "That allowlist entry is gone.");
    await linked(c, row);
    const next = { ...row, ...p.before };
    await allowlistLockout(c, (await allowRows(c.env)).map((r) => (r.id === p.id ? next : r)), "Reverting that");
    await c.env.DB.prepare("UPDATE allowed_ips SET ip_or_cidr = ?, label = ?, tier = ?, user_id = ?, expires_at = ? WHERE id = ?").bind(next.ip_or_cidr, next.label, next.tier, next.user_id, next.expires_at, p.id).run();
    forget(c.env, "allow");
    return `allowlist entry ${next.ip_or_cidr} put back`;
  },
  async deny_add(c, p) {
    need(c, "ips.manage");
    const row = await c.env.DB.prepare("SELECT * FROM denied_ips WHERE id = ?").bind(p.id).first();
    if (!row) fail(409, "conflict", "That block was already lifted.");
    await c.env.DB.prepare("DELETE FROM denied_ips WHERE id = ?").bind(p.id).run();
    forget(c.env, "deny");
    return `${row.ip_or_cidr} unblocked`;
  },
  async deny_remove(c, p) {
    need(c, "ips.manage");
    const r = p.row;
    denyCoversMe(c, r.ip_or_cidr);
    await c.env.DB.prepare("INSERT INTO denied_ips (ip_or_cidr, source, reason, trigger_kind, evidence, expires_at, created_at, created_by, was_allowlisted, sessions_killed) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .bind(r.ip_or_cidr, r.source || "manual", r.reason ?? null, r.trigger_kind ?? null, r.evidence ?? null, r.expires_at ?? null, r.created_at ?? c.now, r.created_by ?? null, r.was_allowlisted ?? 0, 0).run();
    forget(c.env, "deny");
    return `${r.ip_or_cidr} blocked again`;
  },
  async deny_edit(c, p) {
    need(c, "ips.manage");
    const r = await c.env.DB.prepare("UPDATE denied_ips SET reason = ?, expires_at = ? WHERE id = ? RETURNING ip_or_cidr").bind(p.before.reason ?? null, p.before.expires_at ?? null, p.id).first();
    if (!r) fail(409, "conflict", "That deny-list entry is gone.");
    forget(c.env, "deny");
    return `deny-list entry ${r.ip_or_cidr} put back`;
  },
  async device(c, p) {
    need(c, "devices.manage");
    const d = await loadDevice(c, p.id);
    mayActOn(c, deviceOwner(d), "That device");
    const next = { ...d, ...p.before };
    await deviceLockout(c, d, next.status);
    await c.env.DB.prepare("UPDATE admin_devices SET status = ?, label = ?, blocked_reason = ?, approved_by = ?, approved_at = ? WHERE id = ?")
      .bind(next.status, next.label ?? null, next.blocked_reason ?? null, next.approved_by ?? null, next.approved_at ?? null, p.id).run();
    return `device "${next.label || "device"}" put back (${next.status})`;
  },
};
