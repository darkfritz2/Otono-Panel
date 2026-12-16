-- A terminated account's backups stay until the daily/weekly/monthly retention removes them,
-- so the account can be restored if the customer comes back. Its rows no longer go with the
-- account: account_id becomes NULL and username/domain say whose backup it was (written
-- when the account is terminated; filled here for the existing rows).
ALTER TABLE backups
  ADD COLUMN IF NOT EXISTS username VARCHAR(32) NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS domain VARCHAR(253) NOT NULL DEFAULT '';
UPDATE backups b JOIN accounts a ON a.id=b.account_id SET b.username=a.username, b.domain=a.domain WHERE b.username='';
ALTER TABLE backups DROP FOREIGN KEY IF EXISTS fk_backups_account;
ALTER TABLE backups MODIFY account_id BIGINT UNSIGNED NULL;
ALTER TABLE backups ADD CONSTRAINT fk_backups_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE SET NULL;
