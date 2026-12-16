-- Leech protection: per protected directory, the most client addresses one login may use in two hours.
CREATE TABLE IF NOT EXISTS leech_protection (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  path VARCHAR(512) NOT NULL,
  max_logins INT UNSIGNED NOT NULL DEFAULT 4,
  notify_email VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_leech_path (account_id, path),
  CONSTRAINT fk_leech_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS leech_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  path VARCHAR(512) NOT NULL,
  login VARCHAR(64) NOT NULL,
  addresses INT UNSIGNED NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY ix_leech_events_account (account_id, created_at),
  CONSTRAINT fk_leech_events_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
-- When the owner re-enabled a disabled login: the scan then counts only later requests.
CREATE TABLE IF NOT EXISTS leech_reenables (
  account_id BIGINT UNSIGNED NOT NULL,
  path VARCHAR(512) NOT NULL,
  login VARCHAR(64) NOT NULL,
  reenabled_at DATETIME(3) NOT NULL,
  PRIMARY KEY (account_id, path, login),
  CONSTRAINT fk_leech_reenables_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
