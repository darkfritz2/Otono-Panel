-- Web Disk logins (WebDAV) per account
CREATE TABLE IF NOT EXISTS webdisk_accounts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  login VARCHAR(64) NOT NULL,
  password_hash VARCHAR(100) NOT NULL,
  directory VARCHAR(255) NOT NULL DEFAULT '',
  read_only TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_webdisk_login (account_id, login),
  CONSTRAINT fk_webdisk_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

-- Loopback port of the account's Web Disk service (29000..29999)
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS webdisk_port INT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_accounts_webdisk_port ON accounts (webdisk_port);

-- Mailing lists
CREATE TABLE IF NOT EXISTS mailing_lists (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT UNSIGNED NOT NULL,
  domain_id BIGINT UNSIGNED NOT NULL,
  address VARCHAR(255) NOT NULL UNIQUE,
  owner_email VARCHAR(255) NOT NULL,
  description VARCHAR(255) NOT NULL DEFAULT '',
  post_policy VARCHAR(10) NOT NULL DEFAULT 'members',
  reply_to VARCHAR(10) NOT NULL DEFAULT 'list',
  subject_prefix VARCHAR(40) NOT NULL DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_mailing_lists_account FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
  CONSTRAINT fk_mailing_lists_domain FOREIGN KEY (domain_id) REFERENCES mail_domains(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mailing_list_members (
  list_id BIGINT UNSIGNED NOT NULL,
  email VARCHAR(255) NOT NULL,
  PRIMARY KEY (list_id, email),
  CONSTRAINT fk_list_members_list FOREIGN KEY (list_id) REFERENCES mailing_lists(id) ON DELETE CASCADE
);
