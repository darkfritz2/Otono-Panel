-- What a server besides the panel's own runs: its web stack decides the engine of its sites,
-- its PHP runtimes ("8.3/fpm", comma separated) which versions they may use. Read from its
-- agent when it answers (internal/api/node_stack.go); the panel's own server keeps using the
-- setting web.stack and the table php_versions.
ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS web_stack VARCHAR(20) NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS php_runtimes VARCHAR(1000) NOT NULL DEFAULT '';
