-- +goose Up
CREATE TABLE audit_records (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant      TEXT NOT NULL,
    identity_hmac BYTEA NOT NULL,
    auth_method TEXT NOT NULL,
    source_ip_hmac BYTEA,
    session_id  TEXT,
    role        TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    catalog_version TEXT NOT NULL,
    model       TEXT,
    tools_requested TEXT[] NOT NULL DEFAULT '{}',
    tools_stripped  TEXT[] NOT NULL DEFAULT '{}',
    tool_calls_emitted JSONB NOT NULL DEFAULT '[]'::jsonb,
    detection_verdict TEXT NOT NULL,
    detection_rules_matched TEXT[] NOT NULL DEFAULT '{}',
    verdict     TEXT NOT NULL,
    verdict_source TEXT NOT NULL,
    verdict_reason_code TEXT NOT NULL,
    latency_ms  INTEGER NOT NULL DEFAULT 0,
    prev_hash   BYTEA,
    this_hash   BYTEA NOT NULL,
    CHECK (octet_length(identity_hmac) = 32),
    CHECK (octet_length(this_hash) = 32),
    CHECK (prev_hash IS NULL OR octet_length(prev_hash) = 32)
);

CREATE INDEX audit_records_tenant_ts ON audit_records (tenant, ts);
CREATE INDEX audit_records_tenant_verdict ON audit_records (tenant, verdict);
CREATE INDEX audit_records_tenant_role ON audit_records (tenant, role);
CREATE INDEX audit_records_tenant_reason ON audit_records (tenant, verdict_reason_code);

-- +goose Down
DROP TABLE IF EXISTS audit_records;
