-- All Plates in All States: accounts and saved progress (D1).
-- Apply with: npx wrangler d1 execute allplatesinallstates-db --remote --file schema.sql

CREATE TABLE IF NOT EXISTS users (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email       TEXT NOT NULL UNIQUE,          -- lower case
  pw_alg      TEXT NOT NULL,
  pw_iter     INTEGER NOT NULL,
  pw_salt     TEXT NOT NULL,
  pw_hash     TEXT NOT NULL,
  verified_at INTEGER,                       -- ms; NULL until the emailed code is entered
  created_at  INTEGER NOT NULL
);

-- Session tokens are stored only as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device     TEXT,
  created_at INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

-- Six-digit email codes (verify / reset), stored as keyed hashes.
CREATE TABLE IF NOT EXISTS codes (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose    TEXT NOT NULL,                  -- 'verify' | 'reset'
  code_hash  TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  tries      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, purpose)
);

-- One progress document per user (JSON: { seen, removed, current }).
CREATE TABLE IF NOT EXISTS progress (
  user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  doc        TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Fixed-window rate limits, keyed by a hash of the IP or email.
CREATE TABLE IF NOT EXISTS rate_limits (
  k          TEXT PRIMARY KEY,
  n          INTEGER NOT NULL,
  window_end INTEGER NOT NULL
);
