-- The e-mail address of an extra user must not keep a new hosting account from using the same
-- address. email_scope: the account an extra user belongs to, 0 for every other user. An address is
-- unique within one scope.
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_scope BIGINT UNSIGNED NOT NULL DEFAULT 0;
UPDATE users u JOIN (SELECT user_id,MIN(account_id) AS account_id FROM subuser_accounts GROUP BY user_id) s ON s.user_id=u.id SET u.email_scope=s.account_id WHERE u.role='subuser';
ALTER TABLE users ADD UNIQUE INDEX IF NOT EXISTS uq_users_email_scope (email,email_scope);
ALTER TABLE users DROP INDEX IF EXISTS email;
