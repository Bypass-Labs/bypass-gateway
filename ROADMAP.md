# Roadmap

Status reviewed against source `9dca39f` and release `v1.0.273` on 2026-11-15.
This is a prioritized direction, not a delivery schedule. Changes and proposals
belong in [Discussions](https://github.com/Bypass-Labs/bypass-gateway/discussions) or a
linked issue. [Known limitations](docs/known-limitations.md) describe what users
must account for today.

| Priority | Work | Completion evidence |
| --- | --- | --- |
| Before public launch | Apache-2.0 licensing, dependency attribution, community/security channels, and history/provenance review | Consistent source/package terms; retained third-party notices; no unresolved publication-sensitive material in the history and assets actually exposed |
| Before public launch | Isolated external-contributor CI | Fork PR tests run without production secrets, persistent trusted runners, or write permissions; trusted native qualification remains separate |
| Near term | Close outstanding installed-product acceptance gaps | Exact release, native OS/account/browser, redacted reproduction, expected/actual behavior, and cleanup evidence; green unit tests alone do not close an incident |
| Near term | macOS production distribution | Developer ID/notarization plus the full declared native matrix, production enrollment, Safari, and prior-release upgrade evidence; unsigned alpha remains a separate supported release lane |
| Near term | Linux and Windows acceptance follow-up | Resolve the historical Linux authentication/device-to-portal incident and validate outstanding user-service, policy, capture, routing/exclusion, and history scenarios |
| Near term | Provider transport reliability | Maintain fixtures and live canaries for supported websites; qualify currently pending web transports before advertising complete capture |
| Next | Shared daemon enforcement state | Durable, cross-replica budgets, rate limits, replay and session state with restart/concurrency tests and a migration path |
| Next | Tool capability delivery and trusted ingress | End-to-end scope-token delivery/verification at tool backends; an authenticated mTLS ingress before enabling header-based identity |
| Next | Broader observability and audit hardening | Documented metrics/export contracts, external integrity anchoring, and tested retention/deletion semantics |
| Later / design exploration | Daemon hot reload, broader inference APIs, deeper tool argument analysis, MCP integration, deployment charts | Concrete proposals, threat models, compatibility tests, and operator documentation before a shipped claim |

## Already implemented, with boundaries

- Authenticated Chat Completions proxy, role/catalog policy, detection, supported
  pattern redaction, tool-call checks, and optional PostgreSQL audit/reporting.
- Control-plane enrollment, application policy, signed bundles, rule lifecycle,
  Activity, English/Russian UI, and organization onboarding.
- Windows, Linux, and macOS client artifacts plus a Chromium MV3 extension.
- Exact-candidate release gates, Windows release QA, macOS native alpha
  qualification, checksummed publication, and public-download verification.

These are implemented capabilities, not universal platform/provider parity.
The [release record](docs/releases.md) and [coverage matrix](docs/known-limitations.md)
state what was actually exercised. The technical requirements document and old
`docs/superpowers/` plans are design history, not additional promises.
