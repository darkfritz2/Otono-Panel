-- Extra users of an account: subuser_accounts (045) links them, permissions holds the allowed areas
-- as a JSON list (NULL: none). invite marks a one-time link the account owner made, which works
-- while password reset by e-mail is off.
ALTER TABLE subuser_accounts ADD COLUMN IF NOT EXISTS full_name VARCHAR(80) NOT NULL DEFAULT '';
ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS invite TINYINT(1) NOT NULL DEFAULT 0;
