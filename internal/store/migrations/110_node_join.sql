-- A server joins with one pasted command (docs/REMOTE_NODES.md). The token is stored as its
-- SHA-256 only; joined_at makes the certificate request single-use while the token still
-- lets the joining server report its progress until join_expires_at.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS join_token_hash CHAR(64) NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS join_expires_at DATETIME(3) NULL;
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS joined_at DATETIME(3) NULL;
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS join_step VARCHAR(200) NOT NULL DEFAULT '';
-- The address the panel reaches the node at, and the one its accounts' DNS records get.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS address VARCHAR(64) NOT NULL DEFAULT '';
