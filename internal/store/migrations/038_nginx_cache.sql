ALTER TABLE accounts ADD COLUMN nginx_cache TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN nginx_cache_ttl INT UNSIGNED NOT NULL DEFAULT 600;

UPDATE feature_items SET enabled=1
  WHERE feature_key='nginx_cache'
  AND list_id IN (SELECT id FROM feature_lists WHERE preset='default');
