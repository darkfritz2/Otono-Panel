-- Backup engine for the account's home: rsync (hard-linked snapshot folders) or restic
-- (a deduplicated repository per account, cmd/otono-agent/backup_restic.go).
ALTER TABLE backup_settings ADD COLUMN IF NOT EXISTS engine VARCHAR(10) NOT NULL DEFAULT 'rsync';
