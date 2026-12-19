-- Sign-in through an OpenID Connect provider. client_secret is sealed (security.SealTOTP).
-- issuer and subject are VARBINARY: a subject is compared byte for byte, "a" is not "A" or "a ".
CREATE TABLE IF NOT EXISTS oidc_settings (
  id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  issuer VARCHAR(255) NOT NULL DEFAULT '',
  client_id VARCHAR(255) NOT NULL DEFAULT '',
  client_secret VARCHAR(2000) NOT NULL DEFAULT '',
  label VARCHAR(60) NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_identities (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  issuer VARBINARY(255) NOT NULL,
  subject VARBINARY(255) NOT NULL,
  name VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_login_at DATETIME(3) NULL,
  UNIQUE KEY uq_user_identities_subject (issuer, subject),
  UNIQUE KEY uq_user_identities_user (user_id, issuer),
  CONSTRAINT fk_user_identities_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
