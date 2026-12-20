-- LiteSpeed Cache: the page cache of a site on a LiteSpeed web stack (docs/LITESPEED.md)
ALTER TABLE sites ADD COLUMN IF NOT EXISTS lscache TINYINT(1) NOT NULL DEFAULT 0;

-- The new feature starts as the NGINX page cache is set on each feature list
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled) SELECT list_id,'lscache',enabled FROM feature_items WHERE feature_key='nginx_cache';
