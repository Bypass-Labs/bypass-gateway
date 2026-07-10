-- +goose Up
-- Finding the authoritative leaf is on every audit write path. Without this
-- index the anti-join scans the tenant history for each candidate and makes
-- large seed/import workloads progressively quadratic.
CREATE INDEX IF NOT EXISTS audit_records_tenant_prev_hash
    ON audit_records (tenant, prev_hash)
    WHERE prev_hash IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS audit_records_tenant_prev_hash;
