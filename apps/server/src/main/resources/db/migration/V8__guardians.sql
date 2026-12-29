-- Guardians: a recovery key split between teammates. Every share is sealed to its guardian in the owner's
-- browser, and every reply is sealed to the requester's one-time key, so nothing here can be opened by the server.

CREATE TABLE guardian_sets (
    id          UUID PRIMARY KEY,                                    -- client generated (bound into every seal)
    owner_id    UUID        NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    threshold   INT         NOT NULL,
    total       INT         NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    ended_at    TIMESTAMPTZ,                                         -- the recovery key changed; shares are erased
    end_reason  VARCHAR(16) CHECK (end_reason IN ('KEY_CHANGED','RECOVERED')),
    CHECK (threshold BETWEEN 2 AND total AND total <= 8)
);

CREATE TABLE guardian_shares (
    set_id        UUID        NOT NULL REFERENCES guardian_sets(id) ON DELETE CASCADE,
    share_index   INT         NOT NULL,
    guardian_id   UUID        REFERENCES users(id) ON DELETE SET NULL, -- NULL = they deleted their account
    sealed_share  TEXT,                                              -- NULL once ended, withdrawn or deleted
    accepted_at   TIMESTAMPTZ,
    quiet_until   TIMESTAMPTZ,                                       -- after "that wasn't them": no banner until then
    PRIMARY KEY (set_id, share_index),
    UNIQUE (set_id, guardian_id)
);
CREATE INDEX idx_guardian_shares_guardian ON guardian_shares(guardian_id);

-- One row per "ask my guardians", also for unknown emails (set_id NULL), so both look the same from outside.
CREATE TABLE guardian_requests (
    id             UUID PRIMARY KEY,                                 -- client generated (bound into the spoken code)
    email_mac      VARCHAR(64) NOT NULL,                             -- HMAC(server key, email)
    set_id         UUID        REFERENCES guardian_sets(id) ON DELETE SET NULL,
    ephemeral_key  TEXT        NOT NULL,
    secret_hash    VARCHAR(64) NOT NULL,                             -- SHA-256 of the polling secret
    created_at     TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    closed_at      TIMESTAMPTZ,
    network        VARCHAR(64),                                      -- IPv4 address or IPv6 /64, one open request each
    ip             VARCHAR(64),
    user_agent     VARCHAR(255)
);
CREATE INDEX idx_guardian_requests_email ON guardian_requests(email_mac, created_at DESC);
CREATE INDEX idx_guardian_requests_set ON guardian_requests(set_id);
CREATE INDEX idx_guardian_requests_expiry ON guardian_requests(expires_at);

CREATE TABLE guardian_replies (
    request_id    UUID        NOT NULL REFERENCES guardian_requests(id) ON DELETE CASCADE,
    guardian_id   UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sealed_reply  TEXT,                                              -- NULL = declined, or erased when the request closed
    declined      BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (request_id, guardian_id)
);
