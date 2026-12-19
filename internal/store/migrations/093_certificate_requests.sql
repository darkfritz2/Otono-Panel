-- Certificate requests (CSR) for certificates bought elsewhere. The private key is not here: it is
-- a file on the account's server, and key_name is its name.
CREATE TABLE IF NOT EXISTS certificate_requests (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  domain VARCHAR(255) NOT NULL,
  names TEXT NOT NULL,
  key_type VARCHAR(10) NOT NULL,
  key_name VARCHAR(300) NOT NULL,
  csr TEXT NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  installed_at DATETIME(3) NULL,
  KEY idx_certificate_requests_account (account_id, domain),
  CONSTRAINT fk_certificate_requests_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
