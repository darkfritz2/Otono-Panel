CREATE TABLE IF NOT EXISTS subuser_accounts (
  user_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  permissions JSON NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_subuser_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_subuser_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'subusers',1 FROM feature_lists WHERE preset='default';
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'browser_terminal',1 FROM feature_lists WHERE preset='default';
