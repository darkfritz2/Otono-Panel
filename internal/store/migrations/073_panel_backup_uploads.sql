-- Copies of the panel backup (agent panel.backup: database and /etc/otono) uploaded to the
-- backup destinations when backup_settings.system_files is on; worker panel.backup.upload.
CREATE TABLE IF NOT EXISTS panel_backup_uploads (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(20) NOT NULL,
  destination_id BIGINT UNSIGNED NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'queued',
  remote_path VARCHAR(1000) NOT NULL DEFAULT '',
  error VARCHAR(1000) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  finished_at DATETIME(3) NULL,
  UNIQUE KEY uq_panel_upload (name, destination_id),
  CONSTRAINT fk_panel_upload_destination FOREIGN KEY (destination_id) REFERENCES backup_destinations(id) ON DELETE CASCADE
);
