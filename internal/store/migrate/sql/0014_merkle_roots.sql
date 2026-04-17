-- +goose Up
CREATE TABLE audit_merkle_roots (
    tenant          TEXT NOT NULL,
    day             DATE NOT NULL,
    root_hash       BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
    record_count    INTEGER NOT NULL,
    first_record_id UUID NOT NULL,
    last_record_id  UUID NOT NULL,
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, day)
);

-- +goose Down
DROP TABLE IF EXISTS audit_merkle_roots;
