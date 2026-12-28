-- The hourly delete of old samples, the metrics pages and the choice of a server for a new account
-- all ask by time alone; without these they read the whole table.
ALTER TABLE metric_samples ADD INDEX IF NOT EXISTS idx_metric_time (created_at);
ALTER TABLE account_metric_samples ADD INDEX IF NOT EXISTS idx_account_metric_created (created_at);
ALTER TABLE monitor_events ADD INDEX IF NOT EXISTS idx_monitor_resolved (resolved_at);
