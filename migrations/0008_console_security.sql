-- v0.0.12-alpha: the admin console's full suite (Settings, Security visitors, IP allowlist,
-- deny list, country rule, devices, security alerts, account locks, per-person MFA rules,
-- and a hash-chained, revertible audit log). Additive only: new tables and new columns.

-- Console settings, one row per key (src/security.js SETTINGS lists the keys and defaults).
CREATE TABLE IF NOT EXISTS console_settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by INTEGER
);

-- Addresses allowed to reach the admin host (only enforced while the admin_allowlist setting is on).
-- tier 0 = recorded only, 1 = may reach the admin host, 2 = also skips device approval.
CREATE TABLE IF NOT EXISTS allowed_ips (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_or_cidr     TEXT NOT NULL,
  label          TEXT,
  tier           INTEGER NOT NULL DEFAULT 1,
  user_id        INTEGER REFERENCES users(id) ON DELETE CASCADE,
  expires_at     INTEGER,                    -- ms; NULL = never
  created_at     INTEGER NOT NULL,
  created_by     INTEGER
);
CREATE INDEX IF NOT EXISTS allowed_ips_user ON allowed_ips(user_id);

-- Addresses refused on the admin host and on the site's sign-in, sign-up, reset and other API writes.
CREATE TABLE IF NOT EXISTS denied_ips (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_or_cidr      TEXT NOT NULL,
  source          TEXT NOT NULL DEFAULT 'manual',   -- manual | auto
  reason          TEXT,
  trigger_kind    TEXT,                             -- auto only: failed_logins | multi_account | decoy | hostile_score
  evidence        TEXT,                             -- auto only: JSON [{label, value}]
  expires_at      INTEGER,                          -- ms; NULL = permanent
  created_at      INTEGER NOT NULL,
  created_by      INTEGER,
  was_allowlisted INTEGER NOT NULL DEFAULT 0,
  sessions_killed INTEGER NOT NULL DEFAULT 0
);

-- Browsers that signed in to the admin host (a __Host- device cookie; the id is a hash of it).
CREATE TABLE IF NOT EXISTS admin_devices (
  id             TEXT PRIMARY KEY,
  user_id        INTEGER REFERENCES users(id) ON DELETE CASCADE,
  label          TEXT,
  status         TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | blocked | revoked
  browser        TEXT,
  os             TEXT,
  ip             TEXT,
  country        TEXT,
  city           TEXT,
  first_seen     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  sign_ins       INTEGER NOT NULL DEFAULT 0,
  approved_by    INTEGER,
  approved_at    INTEGER,
  blocked_reason TEXT
);
CREATE INDEX IF NOT EXISTS admin_devices_user ON admin_devices(user_id);

-- Requests to the admin host and sign-in attempts anywhere, aggregated per address per UTC day.
CREATE TABLE IF NOT EXISTS visitors (
  day             TEXT NOT NULL,                    -- YYYY-MM-DD (UTC)
  ip              TEXT NOT NULL,
  first_seen      INTEGER NOT NULL,
  last_seen       INTEGER NOT NULL,
  hits            INTEGER NOT NULL DEFAULT 0,
  refused         INTEGER NOT NULL DEFAULT 0,
  admin_hits      INTEGER NOT NULL DEFAULT 0,
  signin_attempts INTEGER NOT NULL DEFAULT 0,
  signin_failures INTEGER NOT NULL DEFAULT 0,
  rate_limited    INTEGER NOT NULL DEFAULT 0,
  probe_hits      INTEGER NOT NULL DEFAULT 0,
  accounts        TEXT NOT NULL DEFAULT '',         -- keyed-hash prefixes of the emails tried, comma-terminated
  paths           TEXT NOT NULL DEFAULT '',         -- up to ~20 distinct paths, newline-terminated
  country         TEXT,
  region          TEXT,
  city            TEXT,
  asn             INTEGER,
  as_org          TEXT,
  ua              TEXT,
  user_id         INTEGER,
  decision        TEXT,
  PRIMARY KEY (day, ip)
);
CREATE INDEX IF NOT EXISTS visitors_seen ON visitors(last_seen DESC);

-- Security alerts emailed to the owner and super admins.
CREATE TABLE IF NOT EXISTS security_alerts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at    INTEGER NOT NULL,
  event         TEXT NOT NULL,
  subject       TEXT NOT NULL,
  to_addr       TEXT,
  status        TEXT NOT NULL,                      -- sent | failed | throttled | suppressed
  error         TEXT,
  dedupe_key    TEXT,
  suppressed    INTEGER NOT NULL DEFAULT 0,
  ip            TEXT,
  actor_id      INTEGER,
  actor_label   TEXT,
  audit_id      INTEGER,
  owner_lockout INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS security_alerts_key ON security_alerts(dedupe_key, created_at);

-- The audit log becomes hash-chained (sealed in id order, src/audit.js) and revertible.
ALTER TABLE admin_audit ADD COLUMN prev_hash TEXT;
ALTER TABLE admin_audit ADD COLUMN hash TEXT;
ALTER TABLE admin_audit ADD COLUMN outcome TEXT;
ALTER TABLE admin_audit ADD COLUMN undo_kind TEXT;
ALTER TABLE admin_audit ADD COLUMN undo_payload TEXT;
ALTER TABLE admin_audit ADD COLUMN reverted_at INTEGER;
ALTER TABLE admin_audit ADD COLUMN reverted_by INTEGER;

-- Account locks, disabled accounts and per-person second-factor rules.
ALTER TABLE users ADD COLUMN locked_until INTEGER;           -- ms; sign-in refused until then
ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN status_kind TEXT;               -- 'disabled' when suspended_at marks a closed account
ALTER TABLE users ADD COLUMN email_otp_off INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN mfa_required INTEGER;           -- NULL follows the site policy, 1 always, 0 never

-- Where a session signed in from (for the console's sessions and addresses).
ALTER TABLE sessions ADD COLUMN ip TEXT;
ALTER TABLE sessions ADD COLUMN country TEXT;
