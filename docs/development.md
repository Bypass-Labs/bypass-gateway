# Development

Run commands from the repository root unless shown otherwise. Use a disposable
local environment for native routing/trust and database tests.

## Prerequisites

- Git, Go 1.26.11 or newer (`go.mod` is authoritative), and `make`.
- Node.js 24 and npm for web/extension checks. Root `package.json` lists the
  supported Node ranges; use the same Node version across npm workspaces.
- Python 3 for QA helpers. Native scripts may require platform-specific tools.
- PostgreSQL 16 for database integration tests; Docker Compose v2 is optional.
- macOS packaging needs Xcode command-line tools. Linux packaging needs
  `dpkg-deb`, `rpmbuild`, `cpio`, and the tools declared by the packaging script.
  Windows MSI builds need the documented Windows/WiX environment.

## Build and run

```sh
make build          # bin/aifw and bin/aifw-admin
make demo-build     # combined control plane and scripted demo
make wcf            # management CLI
make help           # platform/package targets and descriptions
```

For a local scripted workspace, run from a shell without production credentials:

```sh
AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1 \
  ./bin/aifw-demo -addr 127.0.0.1:8081 -configs configs/demo
```

Open `http://127.0.0.1:8081/demo`; Ctrl-C stops the process. The demo is bound to
loopback and seeds synthetic data. `AIFW_DEMO_IGNORE_ENV_FILE=1` skips environment files
but does not clear variables already exported by the parent shell. The standalone
daemon has a separate [quick start](gateway-daemon.md).

For configured control-plane development, copy `.env.example` to `.env`,
restrict it with `chmod 600 .env`, and set only the features you need. Never
commit it. Database-backed operation requires a stable audit HMAC key in addition
to the database URL. Live provider calls require your own provider credentials
and can incur charges. The default scripted path does not call a model provider.
Neither a provider account nor the project's hosted service is required to build
the source or run local unit tests.

The [server configuration guide](server-configuration.md) covers Firebase,
provider keys, database settings, environment-only hosting, and file selection.
Existing `.env.demo` deployments remain compatible; `.env` takes precedence
when present, and exported values take precedence over either file.

## Checks

### Go

```sh
make fmtcheck
go vet ./...
go test -short -count=1 -race ./...
make build
./scripts/lint-identity.sh
./scripts/lint-catalog-leaf.sh
./scripts/lint-detection.sh
./scripts/lint-detection-fixture.sh
./scripts/lint-proxy.sh
./scripts/lint-store.sh
./scripts/scan-release-secrets.sh
```

The full unit suite is `make test`; coverage is `make cover`. These commands do
not enforce a published numeric coverage target. CI also runs static analysis,
vulnerability checks, Python harness tests, cross-builds, and packaging checks;
see [ci-engine.yml](../.github/workflows/ci-engine.yml) for exact pinned tooling.
Do not claim a sub-second runtime or complete native acceptance from unit tests.

### Web UI

```sh
npm ci
npm run test:unit
npx playwright install chromium
PLAYWRIGHT_START_SERVER=1 npm run test:e2e
```

Playwright starts an isolated scripted loopback server on port 48082 and waits
for readiness. Stop any process already using that port, or provide a free
loopback `DEMO_URL` with an explicit port. On Linux, Playwright may also need its
documented OS browser dependencies. Some suites require an explicit fixture or
database opt-in; inspect the test and CI job before interpreting skips. Do not
run these mutation-oriented tests against the hosted service.

### Browser extension

```sh
npm --prefix extension ci
npm --prefix extension run typecheck
npm --prefix extension test
npm --prefix extension run build
```

In a dedicated Chromium profile, open `chrome://extensions`, enable developer
mode, select **Load unpacked**, and choose the repository's `extension/` folder
(the folder containing `manifest.json`, not `dist/`). Join your test organization
and grant the required host access. A built extension is not automatically
enrolled and does not have access to every website. Never submit an unredacted
browser profile or captured production request as a fixture.

The root Playwright suite is canonical; `tests/e2e` is a compatibility wrapper.
`test/e2e` contains an older separate harness, not the default contribution path.

### Database integration

Use a dedicated disposable PostgreSQL database that contains no valuable data.
The integration tests exercise schema, lifecycle, and deletion behavior. Set
both variables to that database's DSN in your local shell, then run:

```sh
export TEST_DATABASE_URL='postgres://test_user:test_password@127.0.0.1:5432/aifw_test?sslmode=disable'
export AIFW_TEST_DATABASE_URL="$TEST_DATABASE_URL"
AIFW_DEV=1 go test -tags=integration ./cmd/aifw-demo ./internal/store/migrate \
  ./internal/store/pgstore ./internal/audit ./internal/dashboard -count=1
```

The example password is fixture data, not a credential to reuse on an exposed
database. CI provisions PostgreSQL 16 for these tests. Migrations embedded in
`internal/store/migrate/sql/` are authoritative; root `migrations/` is historical.

### Platform and release changes

Use the [Linux](linux-client-admin-portal-qa.md), [Windows](windows-release-qa.md),
and [macOS](macos-client-qa-handoff.md) qualification guides for the affected
platform. Native QA changes certificates, routing, installations, and user state;
use a dedicated disposable test account/host and retain cleanup evidence.
Never run an entire privileged native harness on your everyday enrolled profile.

## Dependency and notice maintenance

Keep `go.mod`/`go.sum` and the appropriate npm lockfile consistent with source.
Do not update unrelated dependencies in a documentation or bug-fix PR.
After changing a linked runtime module or bundled font, regenerate the retained
license texts and installer notices:

```sh
python3 scripts/update-third-party-notices.py
python3 scripts/update-license-resources.py
```

The generator includes upstream license/notice files from modules actually linked
by the five Go commands across the supported CPU/OS targets. A new optional build
tag, CGO dependency, external runtime, or asset needs an explicit attribution
review; it is not automatically covered by the default inventory.

## Repository map

| Path | Purpose |
| --- | --- |
| `cmd/aifw`, `cmd/aifw-admin` | Standalone proxy and administration CLI |
| `cmd/aifw-demo` | Combined control-plane APIs, embedded web UI, and scripted demo |
| `cmd/wcf-client`, `cmd/wcf` | Endpoint client and management CLI |
| `internal/` | Identity, policy, detection, proxy, persistence, audit, and shared contracts |
| `extension/` | Chromium MV3 extension source, assets, tests, and build tooling |
| `configs/examples/`, `configs/demo/` | Public fixture/sample configurations |
| `deployments/`, `scripts/qa/` | Packaging, deployment examples, native/evidence harnesses |
| `docs/` | Current guides plus explicitly historical requirements/evidence |

For contributor review and fork-CI boundaries, see [CONTRIBUTING](../CONTRIBUTING.md).
