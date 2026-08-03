-- +goose Up
-- Existing records keep the exact canonical representation that produced
-- their stored hash. New binaries explicitly write version 2, while the
-- version 1 default keeps rolling deployments safe when an older binary is
-- still serving requests during migration.
ALTER TABLE audit_records
    ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1;

ALTER TABLE audit_records
    ADD CONSTRAINT audit_records_hash_version_supported
    CHECK (hash_version IN (1, 2));

COMMENT ON COLUMN audit_records.hash_version IS
    'Canonical JSON format used to calculate this_hash; historical rows are version 1';

-- +goose Down
-- Removing the discriminator from a version 2 record would make its stored
-- hash impossible for an older binary to reproduce. Only a database that has
-- never accepted a version 2 record can be downgraded safely.
LOCK TABLE audit_records IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_records WHERE hash_version <> 1) THEN
        RAISE EXCEPTION 'migration 43 downgrade refused: versioned audit evidence exists';
    END IF;
END
$$;
-- +goose StatementEnd

ALTER TABLE audit_records
    DROP CONSTRAINT IF EXISTS audit_records_hash_version_supported;

ALTER TABLE audit_records
    DROP COLUMN IF EXISTS hash_version;
