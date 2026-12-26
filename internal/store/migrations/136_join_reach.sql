-- Where the panel reaches a server behind a router: "address:port", typed by the administrator with Add server.
-- Empty: the address the server joins from, port 7443.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS join_reach VARCHAR(80) NOT NULL DEFAULT '';
