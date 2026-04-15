-- +goose Up
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS schema_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT INTO schema_meta(key, value) VALUES ('schema_version', '9')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

-- +goose Down
DROP TABLE IF EXISTS schema_meta;
