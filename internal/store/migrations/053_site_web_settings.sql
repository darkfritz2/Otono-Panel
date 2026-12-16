-- Per-site MIME types, Apache handlers (JSON lists of ext and type or handler) and compression
ALTER TABLE sites ADD COLUMN IF NOT EXISTS mime_types TEXT NULL;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS handlers TEXT NULL;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS compression VARCHAR(10) NOT NULL DEFAULT 'off';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS compression_types TEXT NULL;

-- Contact information and notification preferences of panel users
ALTER TABLE users ADD COLUMN IF NOT EXISTS secondary_email VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS notify_optout TEXT NULL;

-- Network tools start switched off on feature lists other than the default one
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled) SELECT id,'network_tools',0 FROM feature_lists WHERE preset<>'default';

-- Account software features start switched off on custom feature lists
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled) SELECT l.id,f.k,0 FROM feature_lists l JOIN (SELECT 'app_catalog' AS k UNION SELECT 'perl_modules' UNION SELECT 'pear_packages') f WHERE l.preset='custom';
