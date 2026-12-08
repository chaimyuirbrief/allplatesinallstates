-- v0.0.5-alpha: five tiers (owner, super admin, admin, assistant admin, member) and invitations.
-- The old "moderator" role becomes "assistant_admin". SQLite can't change a CHECK, so the table is rebuilt.
CREATE TABLE roles_new (
  email      TEXT PRIMARY KEY,
  role       TEXT NOT NULL CHECK (role IN ('owner', 'superadmin', 'admin', 'assistant_admin')),
  granted_at INTEGER NOT NULL,
  granted_by INTEGER
);
INSERT INTO roles_new (email, role, granted_at)
  SELECT email, CASE role WHEN 'moderator' THEN 'assistant_admin' ELSE role END, granted_at FROM roles;
DROP TABLE roles;
ALTER TABLE roles_new RENAME TO roles;

CREATE TABLE IF NOT EXISTS invitations (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email       TEXT NOT NULL,
  name        TEXT,
  role        TEXT NOT NULL,             -- a role from roles.js, or 'member'
  token_hash  TEXT NOT NULL UNIQUE,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  invited_by  INTEGER,
  status      TEXT NOT NULL DEFAULT 'pending',  -- pending | accepted | revoked
  accepted_at INTEGER,
  delivery    TEXT                       -- sent | failed | link
);
CREATE INDEX IF NOT EXISTS invitations_email ON invitations(email);
