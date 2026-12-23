-- Moves of an account from one server of the panel to another (internal/worker/transfer.go).
-- undo_state: what a failed move puts back. cleanup: what the old copy consists of, for its removal;
-- the account may be renamed or changed meanwhile, so it is written down when the move starts.
CREATE TABLE IF NOT EXISTS account_transfers (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  from_node BIGINT UNSIGNED NOT NULL,
  to_node BIGINT UNSIGNED NOT NULL,
  username VARCHAR(64) NOT NULL,
  home_dir VARCHAR(255) NOT NULL,
  from_ip VARCHAR(45) NOT NULL,
  to_ip VARCHAR(45) NOT NULL,
  engine VARCHAR(32) NOT NULL,
  move_dns TINYINT(1) NOT NULL DEFAULT 0,
  -- running, undoing, failed, moved (the old copy is there), cleaned (it is gone), forgotten (its server is gone)
  status VARCHAR(20) NOT NULL DEFAULT 'running',
  undo_state MEDIUMTEXT NULL,
  cleanup MEDIUMTEXT NULL,
  message TEXT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  finished_at DATETIME(3) NULL,
  KEY idx_account_transfers_status (status),
  CONSTRAINT fk_account_transfers_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
  CONSTRAINT fk_account_transfers_from FOREIGN KEY (from_node) REFERENCES nodes(id) ON DELETE CASCADE,
  CONSTRAINT fk_account_transfers_to FOREIGN KEY (to_node) REFERENCES nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
