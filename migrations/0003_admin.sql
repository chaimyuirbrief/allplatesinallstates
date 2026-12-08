-- v0.0.2-alpha: admin console (admin.allplatesinallstates.com).
-- Every staff action, as the Console kit's audit log shows it.
CREATE TABLE IF NOT EXISTS admin_audit (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at  INTEGER NOT NULL,
  actor_id    INTEGER,
  actor_email TEXT,
  action      TEXT NOT NULL,
  target_type TEXT,
  target_id   TEXT,
  reason      TEXT,
  ip_addr     TEXT
);
CREATE INDEX IF NOT EXISTS admin_audit_at ON admin_audit(created_at DESC);

-- Account status and staff notes.
ALTER TABLE users ADD COLUMN suspended_at INTEGER;
ALTER TABLE users ADD COLUMN suspended_reason TEXT;
ALTER TABLE users ADD COLUMN notes TEXT;
