-- Email routing per mail domain: local, remote or backup (backup MX).
ALTER TABLE mail_domains ADD COLUMN IF NOT EXISTS routing VARCHAR(10) NOT NULL DEFAULT 'local';

-- Email Routing is available now: switch it on in the built-in feature lists.
UPDATE feature_items fi JOIN feature_lists fl ON fl.id = fi.list_id
SET fi.enabled = 1
WHERE fi.feature_key = 'email_routing' AND fl.preset IN ('default', 'mail_only');
