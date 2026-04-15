# Task: Slice 5 — Postgres-backed store, migrations, admin CLI

Source of truth: /tmp/slice5_plan_FINAL.md (26 sections, ACCEPT_MERGED).

## Files

### internal/store (core)
- [ ] internal/store/store.go — Store interface + domain types
- [ ] internal/store/errors.go — sentinel errors
- [ ] internal/store/memstore/memstore.go — in-memory impl
- [ ] internal/store/memstore/memstore_test.go — memstore unit tests
- [ ] internal/store/storetest/suite.go — shared conformance suite

### migrations
- [ ] migrations/0001_init.sql
- [ ] migrations/0002_tenants.sql
- [ ] migrations/0003_apikeys.sql
- [ ] migrations/0004_roles.sql
- [ ] migrations/0005_catalog_versions.sql
- [ ] migrations/0006_seed_state.sql
- [ ] migrations/0007_tenant_salts.sql
- [ ] migrations/0008_audit_admin.sql
- [ ] migrations/0009_grants_and_rls.sql

### internal/store/migrate
- [ ] internal/store/migrate/migrate.go — goose wrapper + //go:embed
- [ ] internal/store/migrate/versionpin.go — MaxKnownVersion
- [ ] internal/store/migrate/verify.go — SHA-256 hash verify

### internal/store/pgstore
- [ ] internal/store/pgstore/pgstore.go — Open, pool, TLS policy
- [ ] internal/store/pgstore/tenant_store.go
- [ ] internal/store/pgstore/apikey_store.go
- [ ] internal/store/pgstore/role_store.go
- [ ] internal/store/pgstore/catalog_store.go
- [ ] internal/store/pgstore/audit_store.go
- [ ] internal/store/pgstore/salts_store.go
- [ ] internal/store/pgstore/cache.go — atomic snapshot + tenant.Store adapter
- [ ] internal/store/pgstore/pgstore_integration_test.go — build-tagged
- [ ] internal/store/pgstore/slice1_contract_test.go — Slice 1 identity contract

### internal/store/seed
- [ ] internal/store/seed/seed.go — yaml → store importer
- [ ] internal/store/seed/export.go — store → yaml dumper (hash redacted)

### cmd/aifw-admin (subcommands)
- [ ] cmd/aifw-admin/main.go — dispatcher expanded
- [ ] cmd/aifw-admin/migrate.go — up/down/status/verify
- [ ] cmd/aifw-admin/seed.go
- [ ] cmd/aifw-admin/export.go
- [ ] cmd/aifw-admin/tenant.go
- [ ] cmd/aifw-admin/apikey.go
- [ ] cmd/aifw-admin/role.go
- [ ] cmd/aifw-admin/catalog.go
- [ ] cmd/aifw-admin/gdpr.go
- [ ] cmd/aifw-admin/audit.go — audit_admin writer helper
- [ ] cmd/aifw-admin/confirm.go — destructive-op gate

### cmd/aifw (wiring)
- [ ] cmd/aifw/config.go — add Database stanza
- [ ] cmd/aifw/wire.go — pgstore + migrate + seed + cache wire-up
- [ ] cmd/aifw/dsnscrub.go — MaskDSN helper
- [ ] configs/examples/slice5-local.yaml — smoke config

### internal/proxy (readyz extension)
- [ ] internal/proxy/config.go — add PostgresProbe field
- [ ] internal/proxy/health.go — extend handleReadyz in place

### scripts
- [ ] scripts/lint-store.sh

### README
- [ ] README.md — integration + config reference + deployment

## Verify
- [ ] go vet ./...
- [ ] make all
- [ ] go test -race -count=1 ./...
- [ ] bash scripts/lint-identity.sh
- [ ] bash scripts/lint-catalog-leaf.sh
- [ ] bash scripts/lint-detection.sh
- [ ] bash scripts/lint-proxy.sh
- [ ] bash scripts/lint-store.sh
- [ ] ./bin/aifw --version
- [ ] ./bin/aifw-admin version
- [ ] ./bin/aifw-admin migrate status --database-url $TEST_DATABASE_URL
- [ ] smoke: aifw against slice5-local.yaml → /healthz + /readyz → 200

## Results

All 9 migrations, Store interface + memstore + pgstore + cache adapter,
seed-from-YAML, cmd/aifw-admin subcommands, cmd/aifw wiring with
auto-migrate + seed + readyz probe, scripts/lint-store.sh, and a
Slice 1 APIKeyResolver contract test against the pgstore-backed cache
all ship in this slice. `internal/identity/apikey.go` is byte-identical.

Verification:
- `go vet ./...` — clean
- `go test -race -count=1 ./...` — all packages green (23 packages, no new
  failures in pre-existing suites)
- `go test -race -tags=integration ./internal/store/pgstore/...` — 8
  integration tests pass against the local Postgres at
  `postgres://aifw:aifw@127.0.0.1:5432/aifw?sslmode=disable`, including
  `TestSlice1IdentityContract_PreservedWithPostgresBackingStore`
- `make all` — fmtcheck + vet + test + build clean, `bin/aifw` and
  `bin/aifw-admin` produced
- `CGO_ENABLED=0 go build ./cmd/...` — static binaries produced
- All five lint scripts pass: lint-identity, lint-catalog-leaf,
  lint-detection, lint-proxy, lint-store
- Smoke: daemon starts against `configs/examples/slice5-local.yaml`,
  auto-applies all 9 migrations, seeds acme tenant from YAML,
  `/healthz` → 200, `/readyz` → 200 with
  `{"postgres":"ready","server":"ready",...}`, SIGINT clean shutdown.
  `grep aifw:aifw aifw.log` → 0 matches (password never leaks).

Coverage (from `go test -cover`):
- `internal/store/memstore` — 49.5%
- `internal/store/pgstore` — 49.9% (integration)

Deviations from plan (see §"Deviations" below).
