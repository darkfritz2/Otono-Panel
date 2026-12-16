-- advanced_zone_editor (raw zone export/import) was a placeholder stored as disabled.
-- It now works: give every feature list the same value its zone_editor has, so no
-- account loses zone import/export, which zone_editor gated before.
INSERT IGNORE INTO feature_items(list_id,feature_key,enabled)
  SELECT list_id,'advanced_zone_editor',enabled FROM feature_items WHERE feature_key='zone_editor';
UPDATE feature_items a JOIN feature_items z ON z.list_id=a.list_id AND z.feature_key='zone_editor'
  SET a.enabled=z.enabled WHERE a.feature_key='advanced_zone_editor';
