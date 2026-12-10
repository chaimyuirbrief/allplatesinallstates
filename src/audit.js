// The staff audit log (admin_audit): every write, plus a hash chain that shows when a
// row was edited or removed afterwards.
//
// Rows are written by several modules (console, moderation, chat, invitations), some
// inside batches, so they are not hashed as they are inserted. Instead they are
// *sealed*: seal() walks the unsealed rows in id order and gives each
//   hash = sha256(prev_hash | canonical(row))
// chained onto the last sealed row. Sealing is deterministic (the same rows always give
// the same hashes), so two sealers running at once write identical values. The console
// seals after each of its own writes, verify() seals before checking, and the daily cron
// seals whatever is left. Rows written before the chain existed are sealed the first
// time, so they are covered from then on (backfill-safe).
//
// The canonical form leaves out actor_email and blanks every email address (and the
// "[deleted account]" that replaces one): deleting an account anonymises its rows
// (Privacy Policy), and that must not read as tampering. reverted_at/reverted_by and the
// undo columns are outside the hash, so marking a row reverted keeps the chain intact.
import { sha256 } from "./lib.js";

const REDACT = /\S*(?:@|\[deleted account\])\S*/g;
export const canonical = (r) => JSON.stringify([
  Number(r.id), Number(r.created_at), r.actor_id == null ? null : Number(r.actor_id), String(r.action ?? ""),
  r.target_type ?? null, r.target_id == null ? null : String(r.target_id),
  r.reason == null ? null : String(r.reason).replace(REDACT, "•"), r.ip_addr ?? null, r.outcome ?? null,
]);
export const chainHash = (prev, row) => sha256(`${prev || ""}|${canonical(row)}`);

const COLS = "id, created_at, actor_id, action, target_type, target_id, reason, ip_addr, outcome, prev_hash, hash";

/** Seal every unsealed row, oldest first. Returns how many were sealed. */
export async function seal(env, max = 2000) {
  const { results } = await env.DB.prepare(`SELECT ${COLS} FROM admin_audit WHERE hash IS NULL ORDER BY id LIMIT ?`).bind(max).all();
  if (!results.length) return 0;
  let prev = (await env.DB.prepare("SELECT hash FROM admin_audit WHERE hash IS NOT NULL AND id < ? ORDER BY id DESC LIMIT 1").bind(results[0].id).first())?.hash || "";
  const stmts = [];
  for (const r of results) {
    const h = await chainHash(prev, r);
    stmts.push(env.DB.prepare("UPDATE admin_audit SET prev_hash = ?, hash = ? WHERE id = ? AND hash IS NULL").bind(prev, h, r.id));
    prev = h;
  }
  for (let i = 0; i < stmts.length; i += 100) await env.DB.batch(stmts.slice(i, i + 100));
  return results.length;
}

/**
 * Seal, then recompute the chain oldest → newest. A row whose content changed no longer
 * matches its hash; a removed row leaves the next one pointing at a hash nobody carries.
 */
export async function verify(env, max = 20000) {
  await seal(env);
  const { results: rows } = await env.DB.prepare(`SELECT * FROM (SELECT ${COLS} FROM admin_audit ORDER BY id DESC LIMIT ?) ORDER BY id`).bind(max).all();
  if (!rows.length) return { intact: true, checked: 0, message: "The audit log is empty." };
  let prev = rows[0].prev_hash ?? "";
  let checked = 0;
  for (const r of rows) {
    if (!r.hash) return { intact: false, checked, break_at: r.id, message: `Entry #${r.id} has no hash: it was written after sealing stopped. Verify again.` };
    if ((r.prev_hash ?? "") !== prev) return { intact: false, checked, break_at: r.id, message: `Entry #${r.id} points at a hash no earlier entry carries: an entry before it was removed.` };
    if ((await chainHash(prev, r)) !== r.hash) return { intact: false, checked, break_at: r.id, message: `Entry #${r.id} does not match its recorded hash: it was changed after it was written.` };
    prev = r.hash;
    checked++;
  }
  return { intact: true, checked, message: `The chain is intact across ${checked} entr${checked === 1 ? "y" : "ies"} (#${rows[0].id} to #${rows.at(-1).id}).` };
}

/** Insert one row (the console's writes go through here) and return its id. */
export async function writeAudit(env, row) {
  const r = await env.DB.prepare(
    `INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr, outcome, undo_kind, undo_payload)
     VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING id`
  ).bind(row.created_at ?? Date.now(), row.actor_id ?? null, row.actor_email ?? null, row.action, row.target_type ?? null, row.target_id == null ? null : String(row.target_id),
    row.reason == null ? null : String(row.reason).slice(0, 2000), row.ip_addr ?? null, row.outcome ?? null,
    row.undo ? row.undo.kind : null, row.undo ? JSON.stringify(row.undo.payload ?? {}) : null).first();
  await seal(env).catch((e) => console.error("audit seal failed", e?.message));
  return r?.id ?? null;
}
