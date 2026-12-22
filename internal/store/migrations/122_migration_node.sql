-- The server the archive of an import is on, or is downloaded to. NULL is the panel's own.
ALTER TABLE migrations
  ADD COLUMN IF NOT EXISTS node_id BIGINT UNSIGNED NULL;
