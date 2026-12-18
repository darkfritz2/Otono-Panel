-- An account panel session opened by an administrator (login as account) names the
-- administrator's session, so signing out there ends it too. NULL: a normal sign-in.
ALTER TABLE sessions
  ADD COLUMN IF NOT EXISTS parent_hash CHAR(64) NULL,
  ADD INDEX IF NOT EXISTS idx_sessions_parent (parent_hash);
