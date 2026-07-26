# Headless Linux product contract

Status: implementation contract for issue #93 follow-up

## Goal

An administrator who already has a gateway Tenant URL and App ID can protect a
command-line application on Linux without installing a desktop environment,
starting a browser, configuring a machine-wide proxy, or understanding WCF's
internal proxy and CA variables.

The primary journey is:

```sh
sudo apt install ./wcf-client.deb
wcf-client enroll --tenant-url https://gateway.example.com --app-id "$WCF_APP_ID"
wcf-client run -- codex exec "your prompt"
```

The final command must execute only after authenticated signed policy and local
process-scoped TLS inspection are ready.

## Supported environments

WCF detects and reports one of these coverage modes:

1. `desktop`: a supported GNOME or KDE user session. WCF may manage the
   desktop PAC, process environment, and exact operating-system/browser trust.
2. `process`: no supported desktop, but WCF can run as a systemd user service.
   WCF protects explicitly launched child processes.
3. `process`: no supported desktop or systemd user manager. WCF runs in the
   foreground and protects explicitly launched child processes.

Missing desktop or systemd integration must not invalidate otherwise usable
local CA material. Failure to inspect or reconcile operating-system routing may
disable host-wide routing, but it must not disable process-scoped inspection
when WCF conclusively observes that WCF-owned host routing is inactive.

Unknown, partial, or WCF-owned host routing that cannot be safely reconciled
remains fail-closed. The headless path must not weaken desktop routing cleanup
or CA ownership guarantees.

## CLI behavior

### `enroll`

```sh
wcf-client enroll --tenant-url URL --app-id APP_ID
```

This is a user-facing alias for the existing bounded one-shot enrollment. It:

- runs as the enrolling non-root user;
- performs authenticated enrollment;
- atomically saves tenant, device, and refresh credentials;
- does not start the proxy, mutate routing/trust, or open a browser;
- prints enrollment, gateway authentication, and next-step status without
  printing the App ID, tokens, tenant ID, or device ID.

The existing `--enroll-only` interface remains supported.

### `start --headless --foreground`

```sh
wcf-client start --headless --foreground
```

This starts the local proxy and dashboard API without opening a browser or
attempting desktop routing. It restores the last-known-good policy immediately
and refreshes it asynchronously. Organization traffic remains fail-closed
until authenticated policy and TLS inspection are usable.

The process exits non-zero when enrollment, proxy binding, CA initialization,
or initial policy readiness cannot be established. SIGINT/SIGTERM perform
normal shutdown without deleting enrollment.

### `run --`

```sh
wcf-client run -- command arg...
```

`run`:

- loads enrolled configuration;
- verifies a local WCF instance is healthy;
- waits for authenticated signed policy and process-scoped inspection
  readiness with a bounded timeout;
- launches the child without a shell;
- sets upper- and lower-case `HTTP_PROXY` and `HTTPS_PROXY` to the exact local
  WCF proxy;
- points `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS` to
  the exact WCF CA, without changing global trust;
- preserves an existing `NO_PROXY` value while ensuring loopback control
  traffic remains direct;
- returns the child's exit code;
- never writes the App ID, tokens, prompt, or child environment to logs.

It refuses to overwrite conflicting proxy or CA variables unless a future
explicit override option is selected. It refuses recursive `wcf-client run`.

### `doctor --headless`

```sh
wcf-client doctor --headless
```

The diagnostic is non-destructive and emits human-readable results plus an
optional JSON form. It checks:

- installed binary/version;
- non-root profile ownership and permissions;
- enrollment and gateway authentication;
- signed policy readiness;
- CA/key presence, identity, and permissions;
- local proxy/dashboard health;
- process-scoped TLS inspection;
- service state when systemd is available;
- host routing support and state;
- a safe telemetry probe whose gateway receipt is attributable to `linux`.

Desktop routing is `SKIP`, not `FAIL`, when process mode is selected.
Credentials and plaintext prompt content never appear in diagnostic output.

## Readiness model

The existing fields remain for compatibility. Status also exposes:

```json
{
  "coverage_mode": "process",
  "policy_ready": true,
  "proxy_ready": true,
  "process_enforcement_ready": true,
  "host_routing_ready": false,
  "host_routing_supported": false,
  "ready": true
}
```

Definitions:

- `policy_ready`: an authenticated signed policy or valid signed
  last-known-good bundle is published.
- `proxy_ready`: local proxy and dashboard listeners are active.
- `process_enforcement_ready`: policy is ready and usable TLS inspection CA
  material exists. It does not require global trust or host routing because the
  wrapper supplies both to the child.
- `host_routing_ready`: verified WCF-owned host routing and required global
  trust are active.
- `host_routing_supported`: automatic integration is available in the current
  session.
- `ready`: readiness for the selected coverage mode.

For `desktop`, `ready` requires host routing readiness. For `process`, `ready`
requires process enforcement readiness.

## Acceptance criteria

### Minimal non-systemd container

- Exact release package installs.
- Terminal enrollment succeeds.
- `start --headless --foreground` starts without GUI or systemd.
- The local CA remains usable when host routing is conclusively inactive.
- `run -- codex ...` succeeds through WCF.
- Local counters show the request with zero transport errors.
- Gateway Activity records the request with `source=linux`.
- `process_enforcement_ready=true`, `host_routing_supported=false`, and
  `ready=true`.
- Restart with persisted `~/.wcf` restores enrollment, CA identity, and signed
  last-known-good policy.
- Cleanup removes only WCF-owned local state.

### Systemd-capable GUI-less host

- Package user service installs/enables without a desktop.
- Service restart and host/container restart preserve enrollment and policy.
- `run --` succeeds and gateway Activity records `source=linux`.
- Automatic GNOME/KDE routing is reported unsupported, not failed.
- Process readiness remains true.

### Supported desktop regression

- Existing GNOME/KDE routing and trust transactions still pass.
- Unknown/partial routing remains fail-closed.
- Foreign routing/trust is never overwritten or removed.
- Existing `--enroll-only`, `--install`, `--remove`, and
  `--uninstall-cleanup` behavior remains compatible.

## Release evidence

QA evidence includes:

- release tag, commit, artifact SHA-256, distribution, architecture, and
  container/systemd mode;
- exact sanitized commands;
- before/after status JSON;
- one unique Codex marker;
- local request counters;
- gateway Activity source/provider/count;
- service and container restart result;
- cleanup result.

QA completion and Product Manager approval remain separate gates.
