-- +goose Up
CREATE TABLE seed_state (
  id              INT PRIMARY KEY CHECK (id = 1),
  seeded          BOOLEAN NOT NULL,
  source_hash     TEXT NOT NULL,
  seeded_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  seeded_by_hmac  BYTEA NULL
);
INSERT INTO seed_state (id, seeded, source_hash)
  VALUES (1, false, '') ON CONFLICT DO NOTHING;

-- +goose Down
DROP TABLE IF EXISTS seed_state;
