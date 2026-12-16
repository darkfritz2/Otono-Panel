ALTER TABLE accounts ADD COLUMN waf_enabled TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN waf_mode VARCHAR(20) NOT NULL DEFAULT 'on';

CREATE TABLE IF NOT EXISTS malware_scans (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'completed',
  infected INT NOT NULL DEFAULT 0,
  findings JSON NULL,
  started_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  finished_at DATETIME(3) NULL,
  CONSTRAINT fk_scan_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'modsecurity_waf',1 FROM feature_lists WHERE preset='default';
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'malware_scanner',1 FROM feature_lists WHERE preset='default';
