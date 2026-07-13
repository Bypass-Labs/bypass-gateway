-- +goose Up
-- Native (non-Firebase) self-serve accounts. Lets users sign up with an
-- email + bcrypt-hashed password, log in, and onboard an org without an
-- external identity provider. Email is stored already normalized (lowercased)
-- so the primary key doubles as the uniqueness guarantee.

CREATE TABLE IF NOT EXISTS demo.accounts (
    email         TEXT PRIMARY KEY,
    password_hash BYTEA NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS demo.accounts;
