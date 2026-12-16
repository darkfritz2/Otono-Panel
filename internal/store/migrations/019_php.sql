CREATE TABLE IF NOT EXISTS php_versions (
  version VARCHAR(16) NOT NULL PRIMARY KEY,
  fpm_binary VARCHAR(255) NOT NULL DEFAULT 'php-fpm',
  fpm_service VARCHAR(80) NOT NULL DEFAULT 'php-fpm',
  ini_path VARCHAR(255) NOT NULL DEFAULT '/etc/php.d/99-otono.ini',
  extensions JSON NOT NULL,
  ini JSON NOT NULL,
  is_default TINYINT(1) NOT NULL DEFAULT 0,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
);
INSERT IGNORE INTO php_versions(version,fpm_binary,fpm_service,ini_path,extensions,ini,is_default)
VALUES ('8.3','php-fpm','php-fpm','/etc/php.d/99-otono.ini','[]','{"memory_limit":"256M","upload_max_filesize":"64M","post_max_size":"64M","max_execution_time":"120","display_errors":"Off"}',1);
