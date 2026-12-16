-- Interface language per panel user (a locale code such as en or de-AT; en is built in).
ALTER TABLE users ADD COLUMN IF NOT EXISTS language VARCHAR(16) NOT NULL DEFAULT 'en';
