// A Cloudflare D1 stand-in over node:sqlite (test use only): the real migrations, the
// D1 calls the Worker makes (prepare/bind/first/all/run/raw, batch), and D1's habit of
// refusing `undefined` binds. Each makeD1() is a fresh in-memory database.
import { readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const MIGRATIONS = new URL("../migrations/", import.meta.url);

class Stmt {
  constructor(db, sql, args = []) { this.db = db; this.sql = sql; this.args = args; }
  bind(...args) {
    for (const a of args) if (a === undefined) throw new Error(`D1_TYPE_ERROR: undefined bind in ${this.sql.slice(0, 80)}`);
    return new Stmt(this.db, this.sql, args.map((a) => (typeof a === "boolean" ? (a ? 1 : 0) : a)));
  }
  _s() { return this.db.prepare(this.sql); }
  async first(col) {
    const row = this._s().get(...this.args);
    if (!row) return null;
    const plain = { ...row };
    return col ? plain[col] : plain;
  }
  async all() {
    const rows = this._s().all(...this.args).map((r) => ({ ...r }));
    return { results: rows, success: true, meta: {} };
  }
  async raw() { return (await this.all()).results.map((r) => Object.values(r)); }
  async run() {
    if (/\bRETURNING\b/i.test(this.sql)) {
      const rows = this._s().all(...this.args);
      return { success: true, results: rows, meta: { changes: rows.length } };
    }
    const r = this._s().run(...this.args);
    return { success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
  }
}

export function makeD1() {
  const db = new DatabaseSync(":memory:");
  for (const f of readdirSync(MIGRATIONS).filter((n) => n.endsWith(".sql")).sort()) db.exec(readFileSync(new URL(f, MIGRATIONS), "utf8"));
  return {
    _db: db,
    prepare: (sql) => new Stmt(db, sql),
    async batch(stmts) {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        db.exec("COMMIT");
        return out;
      } catch (e) { db.exec("ROLLBACK"); throw e; }
    },
    async exec(sql) { db.exec(sql); return { count: 1 }; },
  };
}
