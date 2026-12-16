-- Why the last issue or install of a certificate failed, in words an account user follows.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS error VARCHAR(500) NOT NULL DEFAULT '';
