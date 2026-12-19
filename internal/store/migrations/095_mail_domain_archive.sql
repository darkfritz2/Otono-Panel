-- A domain's own mail archive (docs/EMAIL_TOOLS.md): which mail is copied, for how many days, and
-- the mailbox that holds the copies. Deleting that mailbox ends the archive.
CREATE TABLE IF NOT EXISTS mail_domain_archives (
  domain_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  mailbox_id BIGINT UNSIGNED NOT NULL,
  incoming TINYINT(1) NOT NULL DEFAULT 0,
  outgoing TINYINT(1) NOT NULL DEFAULT 0,
  internal TINYINT(1) NOT NULL DEFAULT 0,
  keep_days INT UNSIGNED NOT NULL DEFAULT 365,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_mail_archive_domain FOREIGN KEY (domain_id) REFERENCES mail_domains(id) ON DELETE CASCADE,
  CONSTRAINT fk_mail_archive_mailbox FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
