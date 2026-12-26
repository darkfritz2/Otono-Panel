-- The WordPress site a copy was made from (docs/APPS.md, "Pushing a copy to the live site"). NULL: not
-- a copy, or one from before this column. No foreign key: the site may leave the list and come back.
ALTER TABLE app_services ADD COLUMN IF NOT EXISTS staging_of BIGINT UNSIGNED NULL;
