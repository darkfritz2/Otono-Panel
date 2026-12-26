-- Containers are switched on for each server: the setting containers.enabled was for all of them.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS containers TINYINT(1) NOT NULL DEFAULT 0;
UPDATE nodes SET containers=1 WHERE role NOT IN ('dns','panel') AND status<>'joining'
  AND EXISTS (SELECT 1 FROM settings WHERE setting_key='containers.enabled' AND setting_value='true');
DELETE FROM settings WHERE setting_key='containers.enabled';
