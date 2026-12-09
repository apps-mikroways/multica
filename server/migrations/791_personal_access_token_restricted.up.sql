-- A restricted PAT cannot mint or manage credentials (other PATs, CLI session
-- tokens, plugin tokens). It can still renew and revoke itself. Existing rows
-- default to unrestricted, so their behavior does not change.
ALTER TABLE personal_access_token
    ADD COLUMN IF NOT EXISTS restricted BOOLEAN NOT NULL DEFAULT FALSE;
