-- v0.0.9-alpha: chat. Public forums a player joins only by choice, and private chats that
-- open only after both players accept (a request carries no message). Text only, for
-- signed-in players 13+, with message reports, immediate take-down of messages flagged for
-- nudity/sexual content or child safety, chat mutes, and an age confirmation at sign-up.

-- A message in a forum (room) or in a private chat (dm_id); exactly one of the two is set.
CREATE TABLE IF NOT EXISTS chat_messages (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  room       TEXT,
  dm_id      INTEGER REFERENCES dms(id) ON DELETE CASCADE,
  body       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  hidden_at  INTEGER,                 -- taken down, pending staff review or by staff
  hidden_why TEXT                     -- reports | sexual | child_safety | staff
);
CREATE INDEX IF NOT EXISTS chat_room ON chat_messages(room, created_at);
CREATE INDEX IF NOT EXISTS chat_dm ON chat_messages(dm_id, created_at);
CREATE INDEX IF NOT EXISTS chat_by_user ON chat_messages(user_id, created_at);

-- Forums a player joined themselves. Nobody can add anyone else.
CREATE TABLE IF NOT EXISTS chat_members (
  user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  room      TEXT NOT NULL,
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, room)
);

-- Private chats between two players (a_id < b_id). Messages are refused until accepted_at is set.
CREATE TABLE IF NOT EXISTS dms (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  a_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  b_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  requested_by INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  accepted_at  INTEGER,
  declined_at  INTEGER,
  closed_at    INTEGER,
  UNIQUE (a_id, b_id)
);

-- A report can be about one chat message; its text is copied as evidence for staff.
ALTER TABLE reports ADD COLUMN message_id INTEGER;
ALTER TABLE reports ADD COLUMN message_body TEXT;
DROP INDEX IF EXISTS reports_once;
CREATE UNIQUE INDEX IF NOT EXISTS reports_once_v2 ON reports(target_id, reporter_key, reason, coalesce(message_id, 0)) WHERE resolved_at IS NULL;

-- Staff (or the automatic safeguards) can stop a player from chatting.
ALTER TABLE profiles ADD COLUMN chat_muted_at INTEGER;
-- Whether other players may ask this player for a private chat.
ALTER TABLE profiles ADD COLUMN dm_open INTEGER NOT NULL DEFAULT 1;

-- When the person confirmed they are 13 or older (at sign-up, or before chatting).
ALTER TABLE users ADD COLUMN age_confirmed_at INTEGER;
