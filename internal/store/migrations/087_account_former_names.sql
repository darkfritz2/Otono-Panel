-- The user names an account had before a rename. Its databases, database users and FTP logins keep
-- names that start with the old one, so no other account may get it while this account lives.
CREATE TABLE IF NOT EXISTS account_former_names (
  username VARCHAR(64) NOT NULL PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_former_names_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
