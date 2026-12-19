-- Web traffic per site and day, counted from the access logs. A day keeps its highest count, so
-- counting again, or after the log was rotated away, never lowers it. The month's sum goes to
-- accounts.bandwidth_used_mb.
CREATE TABLE IF NOT EXISTS account_traffic (
  domain VARCHAR(255) NOT NULL,
  day DATE NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (domain, day),
  KEY idx_account_traffic_account (account_id, day),
  CONSTRAINT fk_account_traffic_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
-- When disk and bandwidth were last counted; NULL: count at the next minute.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS usage_at DATETIME(3) NULL;
