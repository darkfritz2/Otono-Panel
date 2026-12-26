-- Logins of accounts for private image registries (docs/CONTAINERS.md). secret is sealed with the
-- panel's key; it is empty after a restore, until the owner enters it again.
CREATE TABLE IF NOT EXISTS container_registries (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  registry VARCHAR(255) NOT NULL,
  username VARCHAR(255) NOT NULL,
  secret TEXT NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_container_registry (account_id, registry),
  CONSTRAINT fk_container_registry_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
