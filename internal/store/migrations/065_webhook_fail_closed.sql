-- Blocking hooks (pre.account.* events, internal/webhooks/pre.go): a webhook that does not
-- answer allows the action unless fail_closed is set, in which case the action is refused.
ALTER TABLE webhooks ADD COLUMN IF NOT EXISTS fail_closed TINYINT(1) NOT NULL DEFAULT 0;
