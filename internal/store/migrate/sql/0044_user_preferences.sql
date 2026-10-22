-- +goose Up
-- A language preference belongs to a verified person, independently of their
-- current workspace. The digest includes the authentication provider; equal
-- email addresses from distinct providers are not an ownership link.
CREATE TABLE IF NOT EXISTS demo.user_preferences (
    identity_hash BYTEA PRIMARY KEY CHECK (octet_length(identity_hash) = 32),
    auth_source TEXT NOT NULL CHECK (auth_source IN ('builtin', 'firebase', 'native')),
    language TEXT NOT NULL CHECK (language IN ('en', 'ru', 'es', 'ar')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (updated_at >= created_at)
);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        GRANT USAGE ON SCHEMA demo TO aifw_runtime_role;
        GRANT SELECT, INSERT, UPDATE ON demo.user_preferences TO aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
LOCK TABLE demo.user_preferences IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM demo.user_preferences) THEN
        RAISE EXCEPTION 'migration 44 downgrade refused: durable user preferences exist';
    END IF;
END
$$;
-- +goose StatementEnd
DROP TABLE demo.user_preferences;
