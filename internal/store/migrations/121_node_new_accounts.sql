-- Whether a server takes new accounts (Servers page). Off keeps the accounts it has.
ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS new_accounts TINYINT(1) NOT NULL DEFAULT 1;
