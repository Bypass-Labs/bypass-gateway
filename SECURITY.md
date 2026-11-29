# Security policy

Report suspected vulnerabilities privately to **opensource@bypasslabs.ai** with
the subject `Bypass Gateway security report`. Do not open a public issue or
discussion containing exploit details, credentials, private conversations, or
customer data. If GitHub's **Report a vulnerability** action is enabled on the
repository's Security tab, it is an additional private reporting channel.

Include the affected version/commit and component, prerequisites, a minimal
reproduction using synthetic data, expected and observed behavior, and the
potential impact. Explain whether the issue affects tenant isolation,
authentication, policy enforcement, routing/trust ownership, updates, or data
disclosure. Send a description first if evidence needs a secure transfer method.
Do not test against the hosted service or another person's endpoint without
their authorization.

## Credentials in source

Never hardcode live provider keys, access tokens, or signing credentials. Load
them through the documented environment settings or credential store. The
optional local pre-commit hook scans staged changes, and required CI scans the
current tree plus all commits introduced by a push or PR. See
[Contributing](CONTRIBUTING.md#local-development) to enable the hook.

If a credential is committed, revoke or rotate it immediately, even when the
repository is private. Removing it from current files is insufficient: old
commits, tags, pull requests, cached views, clones, and release artifacts may
retain it. Coordinate history cleanup with maintainers before sharing the
repository. After a history rewrite, clone afresh or carefully rebase clean
local changes; do not merge or push the old history back.

## Supported versions and disclosure

The project is in active development. Security fixes target current `main` and
the latest published release; older releases have no guaranteed backport or
long-term-support window. See [Releases](docs/releases.md). Please report an
issue even if you found it in an older build. There is no guaranteed response
SLA or bug-bounty program. Maintainers will coordinate investigation, fixes,
and disclosure with the reporter where possible.

## Security boundaries

- The daemon enforces only requests sent through its implemented API. Desktop
  coverage depends on routing and trust; browser coverage depends on host
  permissions and supported transports. Neither is a universal endpoint DLP
  or a guarantee against a hostile local administrator.
- Detection reduces risk; it does not guarantee prevention of every prompt
  injection, jailbreak, or data leak. Pattern redaction covers specific formats.
- The desktop client can install a locally generated certificate authority and
  change proxy settings. Use the documented owner-bound setup and removal
  paths; do not share its private keys or enrollment profile.
- The control plane can retain prompt/response content in Activity. Read the
  [privacy boundaries](docs/known-limitations.md#privacy-and-evidence) before
  connecting real users. Hash-chained audit metadata and captured content are
  different data paths.
- `cmd/aifw` currently has process-local enforcement state, including replay,
  rate and budget counters. PostgreSQL configuration does not make those
  counters safe across replicas or durable across restarts.
- Development examples contain intentionally public fixture credentials and
  relaxed local settings. They are not production secrets or deployment defaults.
- Release/native runners are privileged infrastructure. Contributor code must
  not run on them before review and admission to a trusted branch.

See [known limitations](docs/known-limitations.md), the
[operational model](docs/operational-model.md), and platform guides for the
exact coverage and unsupported cases. Compliance report templates are not
certifications or a determination of regulatory compliance.

## Temporary development dependency exception

Until **2026-12-01 00:00 UTC**, root frontend test tooling accepts
[GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf)
for **picomatch 4.0.7** and findings derived solely from that advisory.
Owner: Bypass Labs, opensource@bypasslabs.ai. The advisory was updated on
2026-11-17 and lists no patched version. This is an accepted development-tool
risk, not a vulnerability fix.

The affected matcher is used by Vitest/Vite to discover repository test files.
These commands use repository-controlled patterns; they do not accept visitor
input or run a public Vite server. Root npm dependencies are development-only;
the deployed Go application does not load them, and container build contexts
exclude `node_modules`. Untrusted contributions still require runner admission
under the CI trust policy. Do not expose this tooling to untrusted glob patterns.

`npm run audit:ci` prints the full npm report and rejects other high/critical
findings, unknown dependency paths, production dependencies, changed picomatch
versions, malformed reports, and this exception after its expiry. Extension
audits remain unchanged. Replace the dependency and remove this exception as
soon as an upstream fix is published; do not renew it without reassessment.
