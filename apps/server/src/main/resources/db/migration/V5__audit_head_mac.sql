-- FIX #9: the hash chain lives in the same database as the data, so anyone with write access could
-- rewrite events AND recompute every hash. head_mac = HMAC(KEYVAULT_SERVER_KEY, chain|index|hash)
-- binds the head to a key that is NOT stored in the database. Existing heads stay NULL ("unsigned")
-- until their next event is appended.
ALTER TABLE audit_chain_heads ADD COLUMN head_mac VARCHAR(64);
