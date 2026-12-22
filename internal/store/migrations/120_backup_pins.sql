-- A pinned backup is left out of retention: it stays, with its copies at the destinations, until it
-- is let go (docs/BACKUPS.md).
ALTER TABLE backups ADD COLUMN IF NOT EXISTS pinned TINYINT(1) NOT NULL DEFAULT 0;
