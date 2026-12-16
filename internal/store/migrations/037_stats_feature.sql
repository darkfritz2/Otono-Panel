UPDATE feature_items SET enabled=1
  WHERE feature_key IN ('awstats','analog_stats')
  AND list_id IN (SELECT id FROM feature_lists WHERE preset='default');
