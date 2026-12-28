-- A backup key an administrator typed in, for archives made before the panel kept the servers' keys
-- (internal/api/node_replace.go, giveBackupKey). One per server: typing again replaces it, because
-- the panel cannot check a typed key before an archive is fetched.
ALTER TABLE backup_keys ADD COLUMN IF NOT EXISTS typed TINYINT(1) NOT NULL DEFAULT 0;
