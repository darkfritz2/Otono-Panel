-- ACME certificate authority for AutoSSL and manual issuance. Empty directory = Let's Encrypt.
ALTER TABLE ssl_settings ADD COLUMN acme_directory VARCHAR(500) NOT NULL DEFAULT '';
ALTER TABLE ssl_settings ADD COLUMN eab_kid VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE ssl_settings ADD COLUMN eab_hmac VARCHAR(500) NOT NULL DEFAULT '';
