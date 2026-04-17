-- +goose Up
-- tenant_salts table was created in 0007; add index for time-range queries.
CREATE INDEX tenant_salts_created_at ON tenant_salts (created_at);

-- +goose Down
DROP INDEX IF EXISTS tenant_salts_created_at;
