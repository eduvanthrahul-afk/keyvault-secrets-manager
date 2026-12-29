-- Tripwires: decoy access tokens. They live apart from service_tokens so that no developer-visible query
-- (token lists, token counts) can include one by accident. The decoy key is wrapped by the token itself,
-- so the server cannot read the decoy values, but it does know which tokens are decoys.
CREATE TABLE tripwires (
    id                    UUID PRIMARY KEY,
    project_id            UUID         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    token_id              VARCHAR(32)  NOT NULL UNIQUE,
    name                  VARCHAR(80)  NOT NULL,
    placement             VARCHAR(200) NOT NULL,
    verifier              VARCHAR(64)  NOT NULL,                     -- SHA-256(authSecret), same as service_tokens
    wrapped_env_key       TEXT         NOT NULL,                     -- wraps a decoy key made for this tripwire only
    decoy_project_id      UUID         NOT NULL,                     -- random ids that exist nowhere else
    decoy_environment_id  UUID         NOT NULL,
    environment_name      VARCHAR(60)  NOT NULL,
    environment_slug      VARCHAR(40)  NOT NULL,
    created_by            UUID         REFERENCES users(id) ON DELETE SET NULL, -- a tripwire outlives its creator
    created_at            TIMESTAMPTZ  NOT NULL,
    first_hit_at          TIMESTAMPTZ,
    last_hit_at           TIMESTAMPTZ,
    last_hit_ip           VARCHAR(64),
    hit_count             BIGINT       NOT NULL DEFAULT 0,
    alerted_hits          BIGINT       NOT NULL DEFAULT 0,           -- hits already covered by an alert
    last_alert_at         TIMESTAMPTZ,
    acknowledged_hits     BIGINT       NOT NULL DEFAULT 0,           -- triggered means hit_count > acknowledged_hits
    acknowledged_at       TIMESTAMPTZ,
    acknowledged_by       UUID         REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_tripwires_project ON tripwires(project_id);

CREATE TABLE tripwire_secrets (
    id                  UUID         NOT NULL,
    tripwire_id         UUID         NOT NULL REFERENCES tripwires(id) ON DELETE CASCADE,
    name_ciphertext     TEXT         NOT NULL,
    value_ciphertext    TEXT         NOT NULL,
    comment_ciphertext  TEXT,
    version             INT          NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL,
    updated_at          TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (tripwire_id, id)
);

-- One row per source and burst, not per request, so a noisy thief cannot fill the table.
CREATE TABLE tripwire_hits (
    id           BIGSERIAL PRIMARY KEY,
    tripwire_id  UUID         NOT NULL REFERENCES tripwires(id) ON DELETE CASCADE,
    ip           VARCHAR(64),
    user_agent   VARCHAR(255),
    first_at     TIMESTAMPTZ  NOT NULL,
    last_at      TIMESTAMPTZ  NOT NULL,
    hits         BIGINT       NOT NULL,
    overflow     BOOLEAN      NOT NULL DEFAULT FALSE                 -- "many other sources" once the row cap is reached
);
CREATE INDEX idx_tripwire_hits ON tripwire_hits(tripwire_id, last_at DESC);
