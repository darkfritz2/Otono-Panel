-- Job queue: the worker polls for the oldest queued job, skipping accounts that have a
-- running one (worker.processOne). Without an index on status both parts read the whole
-- table on every poll (the Monitor measured about 56,000 rows read per job returned).
-- (status, id) serves status='queued' ORDER BY id and the status='running' subquery.
ALTER TABLE jobs ADD INDEX IF NOT EXISTS idx_jobs_status (status, id);
