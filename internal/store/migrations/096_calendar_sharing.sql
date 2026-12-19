-- Shared calendars (docs/EMAIL_TOOLS.md) work now: switch them on in the built-in feature lists.
UPDATE feature_items fi JOIN feature_lists fl ON fl.id = fi.list_id
SET fi.enabled = 1
WHERE fi.feature_key = 'calendar_delegation' AND fl.preset IN ('default', 'mail_only');
