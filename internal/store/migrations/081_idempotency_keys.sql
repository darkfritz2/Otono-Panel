-- Idempotency keys of API writes (api/idempotency.go): the first answer to a key is kept for
-- 24 hours and replayed to a retry, so a retried request does not queue a job twice.
CREATE TABLE IF NOT EXISTS idempotency_keys (
  user_id BIGINT UNSIGNED NOT NULL,
  idem_key VARCHAR(100) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  status VARCHAR(10) NOT NULL DEFAULT 'pending',
  response_code SMALLINT NOT NULL DEFAULT 0,
  response_body MEDIUMBLOB NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (user_id, idem_key),
  KEY idx_idempotency_created (created_at),
  CONSTRAINT fk_idempotency_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
