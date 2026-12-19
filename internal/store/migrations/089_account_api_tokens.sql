-- API tokens of an account user: account_id names the one account the token works on, scopes holds
-- its areas (internal/api/access.go). account_id NULL: an administrator's token, as before.
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS account_id BIGINT UNSIGNED NULL;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS read_only TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE api_tokens ADD INDEX IF NOT EXISTS idx_api_tokens_account (account_id);
