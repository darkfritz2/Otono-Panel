-- Monitor (docs/MONITOR.md): PHP request tracing, site probes, check snapshots and the
-- approval queue of the monitor rules.

-- A site traced by the PHP tracer. mode 'log': every request's cost from the pool's
-- PHP-FPM access log; 'deep': also a sampling profile (Excimer) of slow requests.
-- The trace stops at until_at.
CREATE TABLE IF NOT EXISTS php_trace_sites (
  site_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  mode VARCHAR(8) NOT NULL DEFAULT 'log',
  threshold_ms INT UNSIGNED NOT NULL DEFAULT 1000,
  until_at DATETIME(3) NOT NULL,
  started_by BIGINT UNSIGNED NOT NULL DEFAULT 0,
  note VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

-- Cost per script and hour, summed from the access log lines.
CREATE TABLE IF NOT EXISTS php_script_stats (
  site_id BIGINT UNSIGNED NOT NULL,
  hour DATETIME NOT NULL,
  script VARCHAR(255) NOT NULL,
  requests INT UNSIGNED NOT NULL DEFAULT 0,
  errors INT UNSIGNED NOT NULL DEFAULT 0,
  slow INT UNSIGNED NOT NULL DEFAULT 0,
  total_ms BIGINT UNSIGNED NOT NULL DEFAULT 0,
  max_ms INT UNSIGNED NOT NULL DEFAULT 0,
  cpu_ms BIGINT UNSIGNED NOT NULL DEFAULT 0,
  max_mem_kb INT UNSIGNED NOT NULL DEFAULT 0,
  sample_uri VARCHAR(255) NOT NULL DEFAULT '',
  PRIMARY KEY (site_id, hour, script),
  KEY php_script_stats_hour (hour)
);

-- One profiled slow request (deep mode). The data came from a file the account can
-- write: the agent typed and capped every field, and the UI escapes them.
CREATE TABLE IF NOT EXISTS php_trace_samples (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  site_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  uri VARCHAR(255) NOT NULL DEFAULT '',
  method VARCHAR(8) NOT NULL DEFAULT '',
  status SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  duration_ms INT UNSIGNED NOT NULL DEFAULT 0,
  cpu_ms INT UNSIGNED NOT NULL DEFAULT 0,
  mem_kb INT UNSIGNED NOT NULL DEFAULT 0,
  data MEDIUMTEXT NOT NULL,
  KEY php_trace_samples_site (site_id, id)
);

-- Site probes: status, time to first byte and certificate days, per site.
CREATE TABLE IF NOT EXISTS site_probe_samples (
  site_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  status SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  ttfb_ms INT UNSIGNED NOT NULL DEFAULT 0,
  ssl_days INT NULL,
  error VARCHAR(255) NOT NULL DEFAULT '',
  KEY site_probe_samples_site (site_id, created_at),
  KEY site_probe_samples_time (created_at)
);

-- The last result of each monitor check per node (JSON written by the scheduler).
CREATE TABLE IF NOT EXISTS monitor_snapshots (
  node_id BIGINT UNSIGNED NOT NULL,
  kind VARCHAR(32) NOT NULL,
  data MEDIUMTEXT NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (node_id, kind)
);

-- Monitor rules: off, or propose actions into the approval queue. Nothing runs alone.
CREATE TABLE IF NOT EXISTS monitor_rules (
  rule VARCHAR(32) NOT NULL PRIMARY KEY,
  mode VARCHAR(8) NOT NULL DEFAULT 'approve'
);

CREATE TABLE IF NOT EXISTS monitor_approvals (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  rule VARCHAR(32) NOT NULL,
  dedupe_key VARCHAR(191) NOT NULL,
  title VARCHAR(255) NOT NULL,
  action VARCHAR(32) NOT NULL,
  params TEXT NOT NULL,
  status VARCHAR(12) NOT NULL DEFAULT 'pending',
  result VARCHAR(500) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  decided_by BIGINT UNSIGNED NULL,
  decided_at DATETIME(3) NULL,
  KEY monitor_approvals_status (status, id),
  KEY monitor_approvals_key (dedupe_key, status)
);
