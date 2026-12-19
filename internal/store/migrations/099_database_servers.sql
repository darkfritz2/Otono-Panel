-- MariaDB servers for customer databases besides the panel's own server (docs/DATABASES.md). The
-- password is sealed with the panel's key. ca: a CA certificate of its own, empty for the system's.
CREATE TABLE IF NOT EXISTS database_servers (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(60) NOT NULL UNIQUE,
  host VARCHAR(253) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL DEFAULT 3306,
  username VARCHAR(80) NOT NULL,
  password VARCHAR(1000) NOT NULL DEFAULT '',
  tls TINYINT(1) NOT NULL DEFAULT 1,
  ca MEDIUMTEXT NOT NULL,
  is_default TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Which database is on which of them. A name that is not here is on the panel's own server. The
-- names come from account_databases and app_services; the agent keeps the list, this is the copy
-- that the pages read and that gives the agent its list back when it was lost.
CREATE TABLE IF NOT EXISTS database_locations (
  name VARCHAR(64) NOT NULL PRIMARY KEY,
  server_id INT UNSIGNED NOT NULL,
  CONSTRAINT fk_database_locations_server FOREIGN KEY (server_id) REFERENCES database_servers(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
