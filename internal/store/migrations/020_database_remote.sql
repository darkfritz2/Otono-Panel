ALTER TABLE account_databases ADD COLUMN charset VARCHAR(32) NOT NULL DEFAULT 'utf8mb4';
ALTER TABLE account_databases ADD COLUMN remote_hosts TEXT NOT NULL DEFAULT '[]';
