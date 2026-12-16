CREATE TABLE IF NOT EXISTS feature_lists (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(80) NOT NULL UNIQUE,
  preset VARCHAR(20) NOT NULL DEFAULT 'custom',
  global_disabled TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

CREATE TABLE IF NOT EXISTS feature_items (
  list_id BIGINT UNSIGNED NOT NULL,
  feature_key VARCHAR(80) NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (list_id, feature_key),
  CONSTRAINT fk_feature_items_list FOREIGN KEY (list_id) REFERENCES feature_lists(id) ON DELETE CASCADE
);

ALTER TABLE accounts ADD COLUMN feature_list_id BIGINT UNSIGNED NULL;
ALTER TABLE accounts ADD CONSTRAINT fk_accounts_feature_list FOREIGN KEY (feature_list_id) REFERENCES feature_lists(id) ON DELETE SET NULL;
