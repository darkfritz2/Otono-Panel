-- Reverse DNS zones the provider delegated to this server, with their PTR records. Server-owned (no account).
CREATE TABLE IF NOT EXISTS reverse_zones (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  network VARCHAR(64) NOT NULL UNIQUE,
  zone VARCHAR(255) NOT NULL UNIQUE,
  primary_ns VARCHAR(255) NOT NULL,
  admin_email VARCHAR(255) NOT NULL,
  serial BIGINT UNSIGNED NOT NULL DEFAULT 1,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
CREATE TABLE IF NOT EXISTS reverse_records (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  zone_id BIGINT UNSIGNED NOT NULL,
  address VARCHAR(64) NOT NULL,
  ptr VARCHAR(255) NOT NULL,
  UNIQUE KEY uq_reverse_address (zone_id, address),
  CONSTRAINT fk_reverse_records_zone FOREIGN KEY (zone_id) REFERENCES reverse_zones(id) ON DELETE CASCADE
);
