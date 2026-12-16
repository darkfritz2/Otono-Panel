-- New records default to 4 hours (store.DefaultDNSTTL). Existing records keep their TTL.
ALTER TABLE dns_records MODIFY ttl INT UNSIGNED NOT NULL DEFAULT 14400;
