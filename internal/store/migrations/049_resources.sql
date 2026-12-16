-- Per-account limits: max_processes caps the user slice (TasksMax, threads included), entry_processes caps PHP workers per site.
ALTER TABLE packages ADD COLUMN IF NOT EXISTS max_processes INT UNSIGNED NOT NULL DEFAULT 512, ADD COLUMN IF NOT EXISTS entry_processes INT UNSIGNED NOT NULL DEFAULT 10;
