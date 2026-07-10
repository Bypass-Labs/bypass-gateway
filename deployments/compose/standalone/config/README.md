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

## What NOT to put here

- Plaintext API keys. Tenants carry SHA-256 hashes only.
- TLS private keys for the edge. If you want TLS, use the
  `deployments/compose/with-nginx/` topology instead.
- Untracked copies of credentials outside `daemon.yaml` and the Compose `.env`
  file. Both local files are ignored; they must contain the same password until
  the daemon supports a database URL environment override.
