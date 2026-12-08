-- v0.0.8-alpha: community guidelines enforcement (Google Play UGC policy, App Store 1.2):
-- player reports, blocking, an automatic hold after repeated reports, guideline agreement,
-- and contact messages.

-- A report about a player (their road name or conduct). Open until staff resolve it.
CREATE TABLE IF NOT EXISTS reports (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  reporter_key TEXT NOT NULL,          -- HMAC of the reporter (account or IP), to count distinct reporters
  handle      TEXT,                    -- the road name when reported
  reason      TEXT NOT NULL,           -- offensive_name | harassment | impersonation | cheating | other
  details     TEXT,
  created_at  INTEGER NOT NULL,
  resolved_at INTEGER,
  resolved_by INTEGER,
  outcome     TEXT                     -- no_action | renamed | name_cleared | hidden | suspended | deleted
);
CREATE INDEX IF NOT EXISTS reports_open ON reports(target_id, resolved_at);
CREATE UNIQUE INDEX IF NOT EXISTS reports_once ON reports(target_id, reporter_key, reason) WHERE resolved_at IS NULL;

-- Players someone has blocked: never shown to them on leaderboards.
CREATE TABLE IF NOT EXISTS blocks (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, blocked_id)
);

-- Messages from the contact form (also emailed to the staff).
CREATE TABLE IF NOT EXISTS contact_messages (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  email      TEXT NOT NULL,
  topic      TEXT NOT NULL,
  message    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- Taken off leaderboards automatically after reports from several players, until staff review.
ALTER TABLE profiles ADD COLUMN held_at INTEGER;
-- When the player agreed to the Community Guidelines.
ALTER TABLE profiles ADD COLUMN guidelines_at INTEGER;

-- Which password manager made each passkey (its AAGUID), to name it "1Password", "Windows Hello"…
ALTER TABLE passkeys ADD COLUMN aaguid TEXT;
