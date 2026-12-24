-- Replacing a server that is gone for good (docs/REMOTE_NODES.md, internal/api/node_replace.go).
-- replaced_by: the server that took over its DNS zones; its other settings and pages leave it out.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS replaced_by BIGINT UNSIGNED NULL;
-- The keys the servers encrypt account archives with, sealed: without its key an archive cannot be
-- opened once its server is gone or was installed again. No foreign key on node_id: the copy outlives
-- the server's entry. An upload names the key it was made with (internal/worker/job_backup_fetch.go).
CREATE TABLE IF NOT EXISTS backup_keys (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  node_id BIGINT UNSIGNED NOT NULL,
  backup_key TEXT NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_backup_keys_node (node_id)
);
ALTER TABLE backup_uploads ADD COLUMN IF NOT EXISTS key_id BIGINT UNSIGNED NULL;
-- The uploaded backup an account is restored from, because its old server is gone. NULL: a normal move.
ALTER TABLE account_transfers ADD COLUMN IF NOT EXISTS upload_id BIGINT UNSIGNED NULL;
