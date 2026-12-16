-- cPanel-style schedule: daily on chosen weekdays, weekly on one weekday, monthly on the 1st
-- and/or the 15th, each tier with its own count of backups kept (backupssched, worker
-- backup.retention). Days are bit masks: daily_days bit 0 = Sunday .. bit 6 = Saturday;
-- monthly_days bit 0 = the 1st, bit 1 = the 15th. last_scheduled is the server-local date
-- of the last scheduled run. frequency, interval_hours and retention_days are no longer read.
ALTER TABLE backup_settings
  ADD COLUMN IF NOT EXISTS daily_enabled TINYINT(1) NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS daily_days TINYINT UNSIGNED NOT NULL DEFAULT 127,
  ADD COLUMN IF NOT EXISTS daily_keep INT UNSIGNED NOT NULL DEFAULT 7,
  ADD COLUMN IF NOT EXISTS weekly_enabled TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS weekly_day TINYINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS weekly_keep INT UNSIGNED NOT NULL DEFAULT 4,
  ADD COLUMN IF NOT EXISTS monthly_enabled TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS monthly_days TINYINT UNSIGNED NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS monthly_keep INT UNSIGNED NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS run_hour TINYINT UNSIGNED NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS last_scheduled DATE NULL,
  ADD COLUMN IF NOT EXISTS include_suspended TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS include_logs TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS system_files TINYINT(1) NOT NULL DEFAULT 0;
-- The old single frequency becomes the matching tier, keeping its count.
UPDATE backup_settings SET
  daily_enabled = frequency IN ('hourly','daily'), daily_keep = GREATEST(retention_count,1),
  weekly_enabled = frequency = 'weekly', weekly_keep = GREATEST(retention_count,1),
  monthly_enabled = frequency = 'monthly', monthly_keep = GREATEST(retention_count,1);
-- Each backup belongs to one tier; manual and older backups count as daily.
ALTER TABLE backups ADD COLUMN IF NOT EXISTS tier VARCHAR(10) NOT NULL DEFAULT 'daily';
-- An account switched off is left out of scheduled backups (manual ones still run).
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS backup_enabled TINYINT(1) NOT NULL DEFAULT 1;
