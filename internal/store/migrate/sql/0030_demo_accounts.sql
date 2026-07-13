-- +goose Up
-- Native (non-Firebase) self-serve accounts. Lets users sign up with an
-- email + bcrypt-hashed password, log in, and onboard an org without an
-- external identity provider. Email is stored already normalized (lowercased)
-- so the primary key doubles as the uniqueness guarantee.

-- NB: demo.accounts is already the banking customer-accounts table
-- (0012_demo_staging.sql); native login accounts live in their own table.
CREATE TABLE IF NOT EXISTS demo.native_accounts (
    email         TEXT PRIMARY KEY,
    password_hash BYTEA NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS demo.native_accounts;
