-- The panel was renamed: its paths moved from .../nimbus... to .../otono... (see deploy/otono-migrate.sh).
-- Stored paths and defaults follow. The old DKIM record (selector "nimbus") stays so mail already
-- signed with it still verifies; the worker adds the "otono" selector record.
UPDATE nodes SET endpoint = REPLACE(endpoint, '/run/nimbus/', '/run/otono/');
ALTER TABLE nodes ALTER endpoint SET DEFAULT 'unix:///run/otono/agent.sock';
UPDATE php_versions SET ini_path = REPLACE(ini_path, '99-nimbus.ini', '99-otono.ini');
ALTER TABLE php_versions ALTER ini_path SET DEFAULT '/etc/php.d/99-otono.ini';
UPDATE backups SET path = REPLACE(path, '/var/backups/nimbus/', '/var/backups/otono/'), archive_path = REPLACE(archive_path, '/var/backups/nimbus/', '/var/backups/otono/');
UPDATE migrations SET archive_path = REPLACE(archive_path, '/var/backups/nimbus/', '/var/backups/otono/');
UPDATE settings SET setting_value = REPLACE(setting_value, '/etc/nimbus/', '/etc/otono/');
UPDATE ftp_settings SET banner = 'Otono FTP' WHERE banner IN ('Nimbus FTP', 'NimbusPanel FTP');
ALTER TABLE ftp_settings ALTER banner SET DEFAULT 'Otono FTP';
