CREATE TABLE IF NOT EXISTS app_services (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  site_id BIGINT UNSIGNED NULL,
  name VARCHAR(64) NOT NULL,
  runtime VARCHAR(20) NOT NULL,
  command VARCHAR(1000) NOT NULL DEFAULT '',
  port INT NOT NULL DEFAULT 0,
  app_root VARCHAR(500) NOT NULL,
  domain VARCHAR(255) NOT NULL DEFAULT '',
  url VARCHAR(500) NOT NULL DEFAULT '',
  db_name VARCHAR(64) NOT NULL DEFAULT '',
  db_user VARCHAR(64) NOT NULL DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  last_error VARCHAR(1000) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_app_account_name (account_id,name),
  CONSTRAINT fk_app_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'nodejs_apps',1 FROM feature_lists WHERE preset='default';
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'python_apps',1 FROM feature_lists WHERE preset='default';
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'wordpress_installer',1 FROM feature_lists WHERE preset='default';
