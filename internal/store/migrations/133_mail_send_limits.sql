-- Mail an account's own programs may send in an hour (sendmail, PHP mail(), local SMTP without a login).
-- NULL: not set here. Asked in this order: account, Default row of the Isolation page, package, then the
-- server-wide number of the SMTP checks, which only the server itself knows. 0: no limit.
ALTER TABLE packages ADD COLUMN IF NOT EXISTS mail_per_hour INT UNSIGNED NULL;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS lim_mail_per_hour INT UNSIGNED NULL;
ALTER TABLE account_limit_defaults ADD COLUMN IF NOT EXISTS lim_mail_per_hour INT UNSIGNED NULL;
