-- While a server's certificate is renewed, the panel accepts the old and the new fingerprint: both are
-- in this column then, with a comma between them (internal/api/node_renew.go).
ALTER TABLE nodes MODIFY COLUMN cert_fingerprint VARCHAR(255) NOT NULL DEFAULT '';
