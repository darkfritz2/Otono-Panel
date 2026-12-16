-- Per-account disk throughput limit (MB/s, read and write each; 0 = unlimited). lve_iops is the IOPS limit.
ALTER TABLE packages ADD COLUMN IF NOT EXISTS lve_io_mbps INT UNSIGNED NOT NULL DEFAULT 0;
