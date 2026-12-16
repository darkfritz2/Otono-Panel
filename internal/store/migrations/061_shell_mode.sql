-- Shell access per account: normal (bash), jailed (chroot) or disabled (nologin, no browser terminal).
ALTER TABLE accounts ADD COLUMN shell_mode VARCHAR(16) NOT NULL DEFAULT 'normal';
