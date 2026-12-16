-- Per-account resource limits set on the Isolation page; NULL takes the package's value.
-- ssh_jail is the SFTP-only SSH jail (agent account.isolation), now kept in the database.
ALTER TABLE accounts
  ADD COLUMN IF NOT EXISTS lim_cpu_pct INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS lim_memory_mb INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS lim_entry_processes INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS lim_max_processes INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS lim_io_mbps INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS lim_iops INT UNSIGNED NULL,
  ADD COLUMN IF NOT EXISTS ssh_jail TINYINT(1) NOT NULL DEFAULT 0;
