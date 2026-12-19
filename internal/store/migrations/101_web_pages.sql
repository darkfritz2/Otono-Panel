-- The standard pages an administrator (owner_id 0) or a reseller (owner_id: resellers.id) wrote.
-- No row: the standard applies.
CREATE TABLE IF NOT EXISTS web_pages (
  owner_id BIGINT UNSIGNED NOT NULL,
  kind VARCHAR(20) NOT NULL,
  contact VARCHAR(190) NOT NULL DEFAULT '',
  content MEDIUMTEXT NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (owner_id, kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
