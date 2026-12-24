-- What one server does with a setting for every server (node_settings). payload: its own value,
-- the agent call as there (sealed), '' when it follows the common one, with the time it was
-- saved. applied_at: the saved time of the value it last took, so a newer value shows as
-- waiting. error: what it answered to the last call, '' when it took it
-- (internal/worker/server_settings.go).
CREATE TABLE IF NOT EXISTS node_setting_servers (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  node_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(120) NOT NULL,
  op VARCHAR(60) NOT NULL,
  payload MEDIUMTEXT NOT NULL DEFAULT '',
  saved_at DATETIME(3) NULL,
  applied_at DATETIME(3) NULL,
  error VARCHAR(500) NOT NULL DEFAULT '',
  UNIQUE KEY uq_node_setting (node_id, name),
  CONSTRAINT fk_node_setting_servers_node FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
);
