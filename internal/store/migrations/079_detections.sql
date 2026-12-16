-- Site-compromise detections (docs/DETECTIONS.md): one row per finding, keyed by a stable
-- fingerprint so a repeat sighting updates the row instead of adding one. A site's state
-- (clean, suspicious, compromised) is derived from its open findings, never stored.
CREATE TABLE IF NOT EXISTS detection_findings (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  fingerprint CHAR(64) NOT NULL UNIQUE,
  node_id BIGINT UNSIGNED NULL,
  account_id BIGINT UNSIGNED NULL,
  site_id BIGINT UNSIGNED NULL,
  kind VARCHAR(20) NOT NULL,
  rule VARCHAR(64) NOT NULL,
  severity VARCHAR(10) NOT NULL,
  title VARCHAR(255) NOT NULL,
  details JSON NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'open',
  note VARCHAR(255) NOT NULL DEFAULT '',
  seen_count INT UNSIGNED NOT NULL DEFAULT 1,
  first_seen DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  resolved_at DATETIME(3) NULL,
  KEY idx_detect_status (status, severity),
  KEY idx_detect_account (account_id, status),
  KEY idx_detect_site (site_id, status),
  KEY idx_detect_kind (kind, node_id, status),
  CONSTRAINT fk_detect_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
  CONSTRAINT fk_detect_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE SET NULL
);

-- History of a finding: status changes and reactions with who did them. result holds what a
-- reaction needs to be undone (the quarantine path, a WordPress user's old capabilities).
CREATE TABLE IF NOT EXISTS detection_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  finding_id BIGINT UNSIGNED NOT NULL,
  action VARCHAR(40) NOT NULL,
  actor VARCHAR(100) NOT NULL DEFAULT 'system',
  ok TINYINT(1) NOT NULL DEFAULT 1,
  result JSON NULL,
  undone_at DATETIME(3) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_detect_event_finding (finding_id),
  CONSTRAINT fk_detect_event_finding FOREIGN KEY (finding_id) REFERENCES detection_findings(id) ON DELETE CASCADE
);

-- Baselines the checks compare against: a site's known administrators, per scope key.
CREATE TABLE IF NOT EXISTS detection_baselines (
  scope VARCHAR(191) NOT NULL PRIMARY KEY,
  value JSON NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
);

-- Outgoing messages per account per clock hour (UTC), from the Postfix log: the 7-day
-- baseline of the mail burst check. Rows older than 8 days are pruned.
CREATE TABLE IF NOT EXISTS detection_mail_hours (
  account_id BIGINT UNSIGNED NOT NULL,
  hour DATETIME NOT NULL,
  sent INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (account_id, hour),
  CONSTRAINT fk_detect_mail_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- Last run of each check on each node, for the page and to space the heavy checks out.
CREATE TABLE IF NOT EXISTS detection_runs (
  check_name VARCHAR(20) NOT NULL,
  node_id BIGINT UNSIGNED NOT NULL,
  started_at DATETIME(3) NOT NULL,
  finished_at DATETIME(3) NULL,
  error VARCHAR(500) NOT NULL DEFAULT '',
  PRIMARY KEY (check_name, node_id)
);
