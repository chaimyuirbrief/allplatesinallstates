-- v0.0.2-alpha: community profiles (leaderboards) and staff roles.
CREATE TABLE IF NOT EXISTS profiles (
  user_id         INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  handle          TEXT,                       -- shown on leaderboards; NULL = not joined
  handle_lc       TEXT UNIQUE,
  home            TEXT,                       -- optional home state abbreviation
  tz              TEXT NOT NULL DEFAULT 'UTC',
  public          INTEGER NOT NULL DEFAULT 1, -- user's choice to appear on leaderboards
  hidden          INTEGER NOT NULL DEFAULT 0, -- set by a moderator
  sightings       INTEGER NOT NULL DEFAULT 0,
  states_complete INTEGER NOT NULL DEFAULT 0,
  xp              INTEGER NOT NULL DEFAULT 0,
  streak          INTEGER NOT NULL DEFAULT 0,
  best_streak     INTEGER NOT NULL DEFAULT 0,
  streak_until    INTEGER NOT NULL DEFAULT 0, -- ms; the streak is current while now < this
  week_key        TEXT,
  week_xp         INTEGER NOT NULL DEFAULT 0,
  badges          INTEGER NOT NULL DEFAULT 0,
  updated_at      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS profiles_week ON profiles(week_key, week_xp DESC);
CREATE INDEX IF NOT EXISTS profiles_xp ON profiles(xp DESC);
CREATE INDEX IF NOT EXISTS profiles_streak ON profiles(streak_until, streak DESC);

-- Staff roles by email. Applies once that email has a confirmed account.
-- The owner row is added by hand (not in the repo):
--   INSERT INTO roles (email, role, granted_at) VALUES ('name@example.com', 'owner', 0);
CREATE TABLE IF NOT EXISTS roles (
  email      TEXT PRIMARY KEY,
  role       TEXT NOT NULL CHECK (role IN ('owner', 'moderator')),
  granted_at INTEGER NOT NULL
);

