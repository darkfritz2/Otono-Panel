-- The last saved value of each setting that applies to every server, as the agent call that
-- sets it (payload sealed: a mail relay's password can be in it). A server that joins, or
-- answers again after it was away, gets them all (internal/worker/every_server.go).
CREATE TABLE IF NOT EXISTS node_settings (
  name VARCHAR(120) NOT NULL PRIMARY KEY,
  op VARCHAR(60) NOT NULL,
  payload MEDIUMTEXT NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT UTC_TIMESTAMP(3)
);
