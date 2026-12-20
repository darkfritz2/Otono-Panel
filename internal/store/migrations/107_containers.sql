-- Container apps (docs/CONTAINERS.md): the rest of an app_services row with runtime 'container'.
CREATE TABLE IF NOT EXISTS app_containers (
  app_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  image VARCHAR(255) NOT NULL,
  container_port INT NOT NULL,
  run_as INT NOT NULL DEFAULT 0,
  memory_mb INT NOT NULL,
  cpu_pct INT NOT NULL,
  env MEDIUMTEXT NOT NULL,
  volumes TEXT NOT NULL,
  template VARCHAR(40) NOT NULL DEFAULT '',
  link_app_id BIGINT UNSIGNED NULL,
  CONSTRAINT fk_container_app FOREIGN KEY (app_id) REFERENCES app_services(id) ON DELETE CASCADE,
  CONSTRAINT fk_container_link FOREIGN KEY (link_app_id) REFERENCES app_services(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- What an account of a package may use for all its containers together. No row: the defaults in
-- worker.ContainerLimitsOf. The feature "containers" decides whether it may have any.
CREATE TABLE IF NOT EXISTS container_limits (
  package_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  max_apps INT NOT NULL,
  memory_mb INT NOT NULL,
  cpu_pct INT NOT NULL,
  CONSTRAINT fk_container_limits_package FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
