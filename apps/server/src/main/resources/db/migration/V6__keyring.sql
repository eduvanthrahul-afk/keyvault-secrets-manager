-- Public keys a user has verified out-of-band, encrypted under their account key.
-- The server can store or withhold it, but cannot add a key to it.
ALTER TABLE users ADD COLUMN keyring TEXT;
