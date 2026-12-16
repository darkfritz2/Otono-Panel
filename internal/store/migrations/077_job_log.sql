-- Progress of a job: one row per step line (the worker's own, the agent's from
-- "job.progress", copied while the call runs) and the job's percentage (NULL: unknown).
CREATE TABLE IF NOT EXISTS job_log (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  job_id BIGINT UNSIGNED NOT NULL,
  line VARCHAR(1000) NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY job_log_job (job_id, id)
);
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS progress TINYINT UNSIGNED NULL;
