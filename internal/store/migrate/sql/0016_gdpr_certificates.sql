-- +goose Up
CREATE TABLE gdpr_erasure_certificates (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant          TEXT NOT NULL,
    erased_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    reason          TEXT NOT NULL,
    records_affected INTEGER NOT NULL,
    salt_destroyed  BOOLEAN NOT NULL DEFAULT true,
    certificate_hash BYTEA NOT NULL CHECK (octet_length(certificate_hash) = 32),
    prev_cert_hash  BYTEA CHECK (prev_cert_hash IS NULL OR octet_length(prev_cert_hash) = 32)
);

CREATE INDEX gdpr_certs_tenant ON gdpr_erasure_certificates (tenant, erased_at);

-- +goose Down
DROP TABLE IF EXISTS gdpr_erasure_certificates;
