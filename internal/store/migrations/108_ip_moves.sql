-- Reserved addresses: never given to a new account or offered in a choice (docs/IP_ADDRESSES.md).
CREATE TABLE IF NOT EXISTS reserved_ips (
  address VARCHAR(45) NOT NULL PRIMARY KEY,
  note VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

-- A move of the server to new addresses. status: open, running, applied, failed, undone, finished.
CREATE TABLE IF NOT EXISTS ip_moves (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  pairs JSON NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'open',
  step VARCHAR(20) NOT NULL DEFAULT '',
  message TEXT NULL,
  job_id BIGINT UNSIGNED NULL,
  wait_until DATETIME(3) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

-- Every value a move changed, so it can be put back. undone: 0 no, 1 put back, 2 left (changed since).
CREATE TABLE IF NOT EXISTS ip_move_changes (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  move_id BIGINT UNSIGNED NOT NULL,
  kind VARCHAR(20) NOT NULL,
  ref VARCHAR(255) NOT NULL,
  zone_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  label VARCHAR(600) NOT NULL DEFAULT '',
  old_value MEDIUMTEXT NOT NULL,
  new_value MEDIUMTEXT NOT NULL,
  undone TINYINT NOT NULL DEFAULT 0,
  INDEX idx_ip_move_changes (move_id, undone),
  CONSTRAINT fk_ip_move_changes FOREIGN KEY (move_id) REFERENCES ip_moves(id) ON DELETE CASCADE
);
