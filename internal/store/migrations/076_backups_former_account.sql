-- The id of the account a terminated account's backup belonged to: Restore account links
-- back only the backups of that account, not those of an older account with the same
-- username and domain (asked first, api restoreAccount).
ALTER TABLE backups ADD COLUMN IF NOT EXISTS former_account_id BIGINT UNSIGNED NULL;
