-- The server a backup's files are on. An account's backup was found through its account's
-- node, and that of a terminated account through the first node: with several servers the
-- row says it itself, also after its account is gone.
ALTER TABLE backups ADD COLUMN IF NOT EXISTS node_id BIGINT UNSIGNED NULL;
UPDATE backups b JOIN accounts a ON a.id=b.account_id SET b.node_id=a.node_id;
UPDATE backups SET node_id=(SELECT id FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1) WHERE node_id IS NULL;
