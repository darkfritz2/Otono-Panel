UPDATE feature_items SET enabled=1
  WHERE feature_key='directory_privacy'
  AND list_id IN (SELECT id FROM feature_lists WHERE preset='default');

INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'ip_blocker',1 FROM feature_lists WHERE preset='default';

CREATE TABLE IF NOT EXISTS ip_blocks (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  cidr VARCHAR(64) NOT NULL,
  note VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_ipblock_account_cidr (account_id, cidr),
  CONSTRAINT fk_ipblock_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
