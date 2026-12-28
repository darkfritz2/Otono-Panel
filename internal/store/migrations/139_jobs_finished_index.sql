-- Old finished jobs are deleted by their end time (worker pruneHistory): without an index each
-- hourly delete would read the whole table.
ALTER TABLE jobs ADD INDEX IF NOT EXISTS idx_jobs_finished (finished_at);
