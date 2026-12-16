CREATE TABLE IF NOT EXISTS git_deployments (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  site_id BIGINT UNSIGNED NULL,
  repo_url VARCHAR(500) NOT NULL,
  branch VARCHAR(120) NOT NULL DEFAULT 'main',
  path VARCHAR(255) NOT NULL DEFAULT 'public_html',
  status VARCHAR(20) NOT NULL DEFAULT 'idle',
  last_commit VARCHAR(80) NOT NULL DEFAULT '',
  last_error VARCHAR(1000) NOT NULL DEFAULT '',
  last_deployed_at DATETIME(3) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_git_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

UPDATE feature_items SET enabled=1
  WHERE feature_key='app_manager'
  AND list_id IN (SELECT id FROM feature_lists WHERE preset='default');
