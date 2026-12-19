-- The panel design a user picked (a name in the ui.design tweak's options; '' follows the server's).
ALTER TABLE users ADD COLUMN IF NOT EXISTS design VARCHAR(16) NOT NULL DEFAULT '';
