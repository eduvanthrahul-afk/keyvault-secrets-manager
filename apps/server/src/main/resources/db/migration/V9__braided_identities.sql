-- Braided identities (X25519 + X-Wing, 1664 characters) no longer fit in 64 characters.
ALTER TABLE users ALTER COLUMN public_key TYPE TEXT;
