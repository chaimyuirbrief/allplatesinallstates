-- v0.0.7-alpha: passkeys and authenticator-app (TOTP) codes.
CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,                 -- credential id (base64url)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,            -- JWK (JSON)
  alg INTEGER NOT NULL,                -- COSE algorithm (-7 ES256, -257 RS256)
  sign_count INTEGER NOT NULL DEFAULT 0,
  label TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);

-- Short-lived sign-in state: second-step tickets and WebAuthn challenges. Ids are stored hashed.
CREATE TABLE IF NOT EXISTS auth_challenges (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                  -- mfa | pk-login | pk-reg
  user_id INTEGER,
  challenge TEXT,
  tries INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);

ALTER TABLE users ADD COLUMN totp_secret TEXT;        -- AES-GCM encrypted with ACCOUNTS_KEY
ALTER TABLE users ADD COLUMN totp_last_counter INTEGER;
ALTER TABLE users ADD COLUMN totp_pending TEXT;       -- set up but not yet confirmed
ALTER TABLE users ADD COLUMN totp_created_at INTEGER;
ALTER TABLE users ADD COLUMN security_nudge_at INTEGER; -- "remind me later" until this time
