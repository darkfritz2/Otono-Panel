-- knownAddress (sign-in) looks up a user's earlier sign-ins by name: without this index it
-- read 90 days of the audit log on every try for a locked name.
ALTER TABLE audit_logs ADD INDEX idx_audit_actor (actor_name, action, created_at);
