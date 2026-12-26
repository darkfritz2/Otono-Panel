-- Copies that a move of a database to another server left where it was (docs/DATABASES.md). Closed to
-- everybody until the administrator deletes them. The agent keeps the list, this is the copy that the
-- pages read. server_id 0 is the MariaDB of the account's own server.
CREATE TABLE IF NOT EXISTS database_old_copies (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(64) NOT NULL UNIQUE,
  account_id BIGINT UNSIGNED NOT NULL,
  server_id INT UNSIGNED NOT NULL DEFAULT 0,
  note TEXT NOT NULL,
  moved_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_database_old_copies_account (account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
