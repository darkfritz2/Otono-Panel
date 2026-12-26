-- The server a job ran on, noted when it starts: afterwards what it was about may be deleted or on another server.
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS node_id BIGINT UNSIGNED NULL;
