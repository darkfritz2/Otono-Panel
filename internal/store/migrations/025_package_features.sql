ALTER TABLE packages ADD COLUMN feature_list_id BIGINT UNSIGNED NULL;
ALTER TABLE packages ADD CONSTRAINT fk_packages_feature_list FOREIGN KEY (feature_list_id) REFERENCES feature_lists(id) ON DELETE SET NULL;
UPDATE packages SET feature_list_id=(SELECT id FROM feature_lists WHERE name='default') WHERE feature_list_id IS NULL;
