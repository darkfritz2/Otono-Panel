-- Terminate with "keep DNS": the zone stays served and only administrators manage it, so it
-- may have no account. A normal terminate still deletes the account's zones (the cascade).
ALTER TABLE dns_zones MODIFY account_id BIGINT UNSIGNED NULL;
