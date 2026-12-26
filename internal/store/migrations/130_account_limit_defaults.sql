-- The Default row on the Isolation page: limits of every account without a value of its own
-- (accounts.lim_*). NULL takes the value of the account's package. One row, id 1.
CREATE TABLE IF NOT EXISTS account_limit_defaults (
  id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  lim_cpu_pct INT UNSIGNED NULL,
  lim_memory_mb INT UNSIGNED NULL,
  lim_entry_processes INT UNSIGNED NULL,
  lim_max_processes INT UNSIGNED NULL,
  lim_io_mbps INT UNSIGNED NULL,
  lim_iops INT UNSIGNED NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO account_limit_defaults(id) VALUES (1);
