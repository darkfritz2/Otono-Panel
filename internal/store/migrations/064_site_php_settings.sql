-- Account PHP selector: per-site PHP options that live in the site's PHP-FPM pool
-- (allow_url_fopen, file_uploads, include_path, open_basedir additions, session.save_path,
-- mail.force_extra_parameters) and the per-site extensions. The agent checks both again
-- whenever it writes the pool.
CREATE TABLE IF NOT EXISTS site_php_settings (
  site_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  settings TEXT NOT NULL,
  extensions TEXT NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_site_php_settings_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
);
