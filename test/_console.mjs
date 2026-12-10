// A whole Worker over the D1 stand-in (test/_d1.mjs), with one account per staff tier and
// a player, signed in, so tests can call the console the way the Console kit does.
import worker from "../src/worker.js";
import { makeD1 } from "./_d1.mjs";
import { sha256, hashPassword } from "../src/lib.js";

export const ADMIN = "admin.allplatesinallstates.com";
export const SITE = "allplatesinallstates.com";
export const TIERS = ["owner", "superadmin", "admin", "assistant_admin"];

export async function makeSite() {
  const DB = makeD1();
  const mail = [];
  const env = {
    DB, ACCOUNTS_KEY: "test-accounts-key", CANONICAL_HOST: SITE, ADMIN_HOST: ADMIN, EMAIL_FROM: "accounts@allplatesinallstates.com",
    EMAIL: { send: async (m) => { if (env.EMAIL.fail) throw new Error("send failed"); mail.push(m); } },
    ASSETS: { fetch: async () => new Response("<!doctype html><p>asset</p>", { headers: { "Content-Type": "text/html" } }) },
  };
  const pw = await hashPassword("correct horse battery");
  const people = {};
  const now = Date.now();
  for (const [key, role] of [["owner", "owner"], ["superadmin", "superadmin"], ["admin", "admin"], ["assistant", "assistant_admin"], ["player", null], ["player2", null]]) {
    const email = `${key}@example.com`;
    const r = await DB.prepare("INSERT INTO users (email, pw_alg, pw_iter, pw_salt, pw_hash, verified_at, created_at, age_confirmed_at) VALUES (?,?,?,?,?,?,?,?) RETURNING id")
      .bind(email, pw.pw_alg, pw.pw_iter, pw.pw_salt, pw.pw_hash, now, now, now).first();
    await DB.prepare("INSERT INTO profiles (user_id, handle, handle_lc, guidelines_at) VALUES (?,?,?,?)").bind(r.id, `${key}_x`, `${key}_x`, now).run();
    if (role) await DB.prepare("INSERT INTO roles (email, role, granted_at) VALUES (?,?,?)").bind(email, role, now).run();
    const token = `tok-${key}-${"x".repeat(30)}`;
    await DB.prepare("INSERT INTO sessions (token_hash, user_id, device, created_at, last_seen, expires_at, ip) VALUES (?,?,?,?,?,?,?)")
      .bind(await sha256(token), r.id, "Chrome on macOS", now, now, now + 864e5, `198.51.100.${r.id}`).run();
    people[key] = { id: r.id, email, token, device: `dev-${key}-${"d".repeat(24)}` };
  }
  people.assistant_admin = people.assistant;

  /** Call the site like a browser. o: { as, body, ip, country, host, device, headers } */
  async function call(method, path, o = {}) {
    const host = o.host ?? ADMIN;
    const headers = new Headers({ "User-Agent": o.ua ?? "Mozilla/5.0 (Macintosh) Chrome/130.0 Safari/537.36", ...(o.headers || {}) });
    headers.set("CF-Connecting-IP", o.ip ?? "203.0.113.10");
    if (o.country) headers.set("CF-IPCountry", o.country);
    const cookies = [];
    if (o.as) cookies.push(`__Host-apas_session=${people[o.as].token}`);
    const dev = o.device === undefined ? (o.as ? people[o.as].device : null) : o.device;
    if (dev) cookies.push(`__Host-apas_device=${dev}`);
    if (cookies.length) headers.set("Cookie", cookies.join("; "));
    let body;
    if (method !== "GET" && method !== "DELETE") {
      headers.set("Content-Type", "application/json");
      if (host === ADMIN && path.startsWith("/api/console") && !headers.has("X-Requested-With")) headers.set("X-Requested-With", "console");
      body = JSON.stringify(o.body ?? {});
    } else if (method === "DELETE" && !headers.has("X-Requested-With")) headers.set("X-Requested-With", "console");
    const later = [];
    const res = await worker.fetch(new Request(`https://${host}${path}`, { method, headers, body }), env, { waitUntil: (p) => later.push(p) });
    await Promise.all(later);
    const ct = res.headers.get("Content-Type") || "";
    const data = ct.includes("json") ? await res.json() : await res.text();
    return { status: res.status, data, res };
  }
  const con = (method, path, o) => call(method, `/api/console${path}`, o);
  const one = (sql, ...a) => DB.prepare(sql).bind(...a).first();
  return { env, DB, mail, people, call, con, one };
}
