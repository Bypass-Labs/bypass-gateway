-- +goose Up
-- Structured gateway rule outcomes are part of the canonical, hash-chained
-- audit record. Empty arrays preserve the canonical representation of records
-- written before this migration.
ALTER TABLE audit_records
    ADD COLUMN rule_outcomes JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE audit_records
    ADD CONSTRAINT audit_records_rule_outcomes_array
    CHECK (jsonb_typeof(rule_outcomes) = 'array');

-- One tenant-filtered read model keeps managed telemetry and its evidence
-- drill-down on exactly the same durable sources and deduplication keys.
-- Integration and maintenance schemas can carry independent Goose histories
-- while sharing the explicitly qualified demo schema. Only the public schema
-- may replace the shared read model; another schema creates it only when it is
-- absent, so replay cannot redirect a working view to temporary tables.
-- +goose StatementBegin
DO $migration$
BEGIN
IF current_schema() = 'public'
   OR to_regclass('demo.durable_policy_rule_evidence') IS NULL THEN
EXECUTE $view$
CREATE OR REPLACE VIEW demo.durable_policy_rule_evidence AS
SELECT
    'gateway'::text AS source,
    record.tenant AS tenant_id,
    record.id AS request_id,
    NULL::text AS device_id,
    record.policy_version,
    record.catalog_version AS catalog_version,
    NULL::text AS bundle_version,
    outcome->>'rule_id' AS rule_id,
    outcome->>'rule_version' AS rule_version,
    outcome->>'configured_action' AS configured_action,
    outcome->>'effective_action' AS effective_action,
    outcome->>'outcome' AS outcome,
    COALESCE((outcome->>'override_applied')::boolean, false) AS override_applied,
    'gateway_evaluated_policy'::text AS evidence_trust,
    record.ts AS observed_at,
    record.model
FROM audit_records AS record
CROSS JOIN LATERAL jsonb_array_elements(record.rule_outcomes) AS outcome
UNION ALL
SELECT
    'verified_client'::text,
    evidence.tenant_id,
    evidence.request_id,
    evidence.device_id,
    evidence.policy_version,
    NULL::text,
    evidence.bundle_version,
    evidence.rule_id,
    evidence.rule_version,
    evidence.configured_action,
    evidence.effective_action,
    evidence.outcome,
    evidence.override_applied,
    evidence.evidence_trust,
    evidence.observed_at,
    NULL::text
FROM demo.policy_rule_evidence AS evidence
$view$;
END IF;
END
$migration$;
-- +goose StatementEnd

-- +goose Down
-- Dropping populated outcomes would make their stored audit hashes impossible
-- to recompute, so only an unused column can be removed safely.
DROP VIEW IF EXISTS demo.durable_policy_rule_evidence;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM audit_records
        WHERE jsonb_array_length(rule_outcomes) > 0
    ) THEN
        RAISE EXCEPTION 'migration 35 downgrade refused: hash-chained rule outcome evidence exists';
    END IF;
END
$$;
-- +goose StatementEnd

ALTER TABLE audit_records
    DROP CONSTRAINT IF EXISTS audit_records_rule_outcomes_array;
ALTER TABLE audit_records
    DROP COLUMN IF EXISTS rule_outcomes;
