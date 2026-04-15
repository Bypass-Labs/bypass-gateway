# Operator config directory

This directory is mounted into the `aifw` container at `/etc/aifw` (read-only).
The daemon reads its configuration tree from here at startup.

Drop the following files in before running `docker compose up`:

| File | Purpose | Upstream example |
|---|---|---|
| `daemon.yaml` | Top-level daemon config (listen address, DB stanza, paths) | `configs/examples/slice5-local.yaml` |
| `catalog.yaml` | Capability catalog (which tools / upstreams exist) | `configs/examples/catalog.yaml` |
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

Then edit `daemon.yaml` so the `database.url` points at the compose
Postgres service:

```yaml
database:
  url: "postgres://aifw:${POSTGRES_PASSWORD}@postgres:5432/aifw?sslmode=disable"
  auto_migrate: true
```

## What NOT to put here

- Plaintext API keys. Tenants carry SHA-256 hashes only.
- TLS private keys for the edge. If you want TLS, use the
  `deployments/compose/with-nginx/` topology instead.
- Postgres credentials. Those live in the compose `.env` file.
