-- Braided identities (X25519 + ML-KEM-1024 + SLH-DSA) no longer fit in 64 characters.
ALTER TABLE users ALTER COLUMN public_key TYPE TEXT;
