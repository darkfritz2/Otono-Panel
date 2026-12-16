-- Database users an account has beyond the one per database in account_databases: a cPanel
-- import brings users with grants on several databases. Account termination drops them.
CREATE TABLE IF NOT EXISTS account_database_users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  username VARCHAR(80) NOT NULL UNIQUE,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_account_database_users_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
