-- Whether FTP sign-ins must be encrypted. Logins made before may be used by programs that know
-- no TLS, so where there are any it starts as a choice of the client.
ALTER TABLE ftp_settings ADD COLUMN IF NOT EXISTS require_tls TINYINT(1) NOT NULL DEFAULT 1;
UPDATE ftp_settings SET require_tls = 0 WHERE EXISTS (SELECT 1 FROM ftp_accounts);
