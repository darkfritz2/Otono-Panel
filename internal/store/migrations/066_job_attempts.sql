-- Job queue: how many times a job was started. A job that is safe to run again (site.apply,
-- dns.apply, ...) and was cut off by a panel restart goes back to the queue up to 3 times
-- instead of failing (worker.Start).
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS attempts INT NOT NULL DEFAULT 0;
