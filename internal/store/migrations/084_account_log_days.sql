-- How many days an account's rotated web logs are kept; 0: as the server's log retention says.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS log_keep_days INT UNSIGNED NOT NULL DEFAULT 0;
