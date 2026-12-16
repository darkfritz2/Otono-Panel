ALTER TABLE sites ADD COLUMN site_type VARCHAR(20) NOT NULL DEFAULT 'main';
ALTER TABLE sites ADD COLUMN parent_id BIGINT UNSIGNED NULL;
ALTER TABLE sites ADD COLUMN redirect_to VARCHAR(500) NOT NULL DEFAULT '';

INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'subdomains',1 FROM feature_lists WHERE preset='default';
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT id,'redirects',1 FROM feature_lists WHERE preset='default';
UPDATE feature_items SET enabled=1 WHERE feature_key IN ('addon_domains','alias_domains')
  AND list_id IN (SELECT id FROM feature_lists WHERE preset='default');
