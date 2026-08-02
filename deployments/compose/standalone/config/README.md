# Operator config directory

This directory is mounted into the `aifw` container at `/etc/aifw` (read-only).
The daemon reads its configuration tree from here at startup. All loaders use
strict YAML field decoding and reject multiple documents.

Drop the following files in before running `docker compose up`:

| File | Purpose | Upstream example |
|---|---|---|
| `daemon.yaml` | Top-level daemon config (listen address, DB stanza, paths) | `configs/examples/slice5-local.yaml` |
| `catalog.yaml` | Capability catalog (models, tools, scopes, and topics roles may reference) | `configs/examples/catalog.yaml` |
| `roles.yaml` | Role definitions and allowlists | `configs/examples/roles.yaml` |
| `tenants/<tenant>.yaml` | One file per tenant (issuers, audience, API key hashes) | `configs/examples/tenants/acme.yaml` |

## Minimal starting point

```bash
# from the repo root
cp configs/examples/slice5-local.yaml \
   deployments/compose/standalone/config/daemon.yaml
cp configs/examples/catalog.yaml \
   deployments/compose/standalone/config/catalog.yaml
cp configs/examples/roles.yaml \
   deployments/compose/standalone/config/roles.yaml
mkdir -p deployments/compose/standalone/config/tenants
cp configs/examples/tenants/acme.yaml \
   deployments/compose/standalone/config/tenants/acme.yaml
```

The copied development config is not container-ready as-is. Make these edits
before starting Compose:

- Set `listen_addr` to `":8080"`.
- Set `tenants_dir`, `catalog_path`, and `roles_path` to their `/etc/aifw/...`
  container paths.
- Replace the local upstream URL with an endpoint reachable from the container.
- Set `database.url` to the Compose Postgres service as shown below.

Generate one URL-safe password and put the same value in the topology's `.env`
file and in `daemon.yaml`. The daemon does not expand `${...}` placeholders in
YAML and does not read `DATABASE_URL`, so committing a literal placeholder will
not work.

```yaml
database:
  url: "postgres://aifw:REPLACE_WITH_THE_ENV_PASSWORD@postgres:5432/aifw?sslmode=disable"
  auto_migrate: true
```

Keep `daemon.yaml` local. This directory's `.gitignore` excludes operator
configuration so the embedded database credential cannot be committed by
accident.

## Operator bearer token for dashboard, GDPR, and setup APIs

With `database.url` and audit enabled (the supplied Compose topology), the
daemon mounts `/api/dashboard/*`, including `/api/dashboard/gdpr/*`. If you
also configure `AIFW_SETUP_ANTHROPIC_KEY`, it mounts `/api/setup/*`. These are
operator-only control-plane routes, not anonymous inference endpoints: startup
fails closed unless an operator credential is present.

Generate a fresh token of at least 32 bytes and place it only in the topology's
ignored `.env` file:

```bash
openssl rand -hex 32
# paste the result as AIFW_OPERATOR_TOKEN=... in ../.env or ../../with-nginx/.env
```

Both shipped Compose files inject `AIFW_OPERATOR_TOKEN` into the daemon. Do
not put the literal token in `daemon.yaml`; the default `operator_auth`
configuration reads that environment variable. Call an exposed control-plane
route with `Authorization: Bearer <AIFW_OPERATOR_TOKEN>`. The nginx template
keeps `/api/dashboard/*` and `/api/setup/*` private by default; expose either
only through an explicitly reviewed operator-only edge route that preserves the
Authorization header.

## Current daemon limits

- `${NAME}` is ordinary text in daemon YAML. In particular,
  `database.url` and `upstreams.<tenant>.api_key` are **not** expanded from
  environment variables. Put literal values in this private mounted file, or
  use only explicitly documented `*_env` fields (for example
  `judge.api_key_env` and operator-auth token env fields).
- `cmd/aifw` always creates an in-memory shared-state store today. Its rate
  limits, JWT replay cache, session-escalation state, scope-token keyrings,
  and role-budget counters reset on restart and are not shared across replicas.
  PostgreSQL makes tenant/auth and audit data durable; catalog and role YAML
  still load at daemon startup, and the database does not change that
  runtime-state limitation.
- The daemon binary embeds its Goose migrations from
  `internal/store/migrate/sql/`; the current maximum embedded schema version
  is **36**. Do not mount or edit the top-level `migrations/` directory to
  migrate this container. Use `database.auto_migrate: true` for the daemon or
  `aifw-admin migrate up|verify` for an explicit operation.

## What NOT to put here

- Plaintext API keys. Tenants carry SHA-256 hashes only.
- TLS private keys for the edge. If you want TLS, use the
  `deployments/compose/with-nginx/` topology instead.
- Untracked copies of credentials outside `daemon.yaml` and the Compose `.env`
  file. Both local files are ignored; `daemon.yaml` and `.env` must contain the
  same database password until the daemon supports a database URL environment
  override. The operator token belongs only in `.env`.
