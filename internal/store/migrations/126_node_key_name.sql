-- The name under which the panel's agent keeps a server's keys (/etc/otono/nodes/<name>). A
-- server can be renamed and its keys stay where they are; '' while it has its first name
-- (store.NodeKeyName).
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS key_name VARCHAR(80) NOT NULL DEFAULT '';
