-- +goose Up
-- Manual groups and their explicit user assignments are production state.
-- Keep them tenant-scoped and durable across gateway replicas and restarts.
CREATE TABLE IF NOT EXISTS demo.manual_groups (
    -- Tenant existence is enforced by the authenticated organization-admin
    -- request path. Do not add an org_registry foreign key here: several
    -- replica/provisioning paths atomically replace the registry with TRUNCATE,
    -- and PostgreSQL blocks that operation even when this table is empty.
    tenant_id  TEXT NOT NULL,
    id         TEXT NOT NULL CHECK (id ~ '^grp-[0-9a-f]{12}$'),
    name       TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 80),
    policy     TEXT NOT NULL DEFAULT '' CHECK (length(policy) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS manual_groups_tenant_name
    ON demo.manual_groups (tenant_id, lower(name));

CREATE TABLE IF NOT EXISTS demo.manual_group_members (
    tenant_id   TEXT NOT NULL,
    group_id    TEXT NOT NULL,
    member_email TEXT NOT NULL CHECK (
        member_email = lower(btrim(member_email))
        AND length(member_email) BETWEEN 3 AND 320
        AND position('@' IN member_email) > 1
    ),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, group_id, member_email),
    FOREIGN KEY (tenant_id, group_id)
        REFERENCES demo.manual_groups (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS manual_group_members_tenant_email
    ON demo.manual_group_members (tenant_id, member_email, group_id);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        GRANT USAGE ON SCHEMA demo TO aifw_runtime_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON demo.manual_groups,
            demo.manual_group_members TO aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
LOCK TABLE demo.manual_groups, demo.manual_group_members IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM demo.manual_groups)
       OR EXISTS (SELECT 1 FROM demo.manual_group_members) THEN
        RAISE EXCEPTION 'migration 42 downgrade refused: durable manual group state exists';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        REVOKE ALL PRIVILEGES ON demo.manual_group_members, demo.manual_groups
            FROM aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE IF EXISTS demo.manual_group_members;
DROP TABLE IF EXISTS demo.manual_groups;
