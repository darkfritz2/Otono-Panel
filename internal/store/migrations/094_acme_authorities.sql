-- ACME certificate authorities besides Let's Encrypt. eab_hmac is sealed with the key file.
CREATE TABLE IF NOT EXISTS acme_authorities (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL UNIQUE,
  directory VARCHAR(500) NOT NULL,
  eab_kid VARCHAR(255) NOT NULL DEFAULT '',
  eab_hmac VARCHAR(1000) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
-- The authority of AutoSSL and of new certificates; 0: Let's Encrypt.
ALTER TABLE ssl_settings ADD COLUMN IF NOT EXISTS authority_id BIGINT UNSIGNED NOT NULL DEFAULT 0;
-- The authority chosen for one certificate; NULL: the one of AutoSSL, 0: Let's Encrypt.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS authority_id BIGINT UNSIGNED NULL;
