# Documentation

Start with the [project README](../README.md), then choose a guide below.
Current runtime behavior takes precedence over historical designs and plans.

## Users and operators

| Guide | Covers |
| --- | --- |
| [Known limitations](known-limitations.md) | Coverage, privacy, unsupported behavior, and unresolved acceptance |
| [Server configuration](server-configuration.md) | Central `.env` template, Firebase, LLM keys, PostgreSQL, and environment-only hosting |
| [Gateway daemon](gateway-daemon.md) | Local proxy quick start, authentication, configuration, and deployment |
| [Linux client](linux-client.md) | Desktop/process modes, DEB/RPM installation, trust, routing, and cleanup |
| [Windows client](windows-client.md) | Interactive-owner installation, enrollment, and support boundaries |
| [macOS client](macos-client.md) | Unsigned alpha versus production qualification, package lifecycle, and ownership |
| [Provider coverage](provider-capture-qualification.md) | Protocol parsers versus website/live-capture qualification |
| [Policy and onboarding](policy-lifecycle-and-onboarding.md) | Application policy, rule drafts/publication, organization enrollment |
| [Desktop enforcement](desktop-enforcement-runtime.md) | Signed policy, routing/trust, offline state, enterprise PAC |
| [Operational model](operational-model.md) | Component ownership, exposure, and audit/content privacy boundaries |
| [Releases](releases.md) | Exact v1.0.273 evidence, candidate/publication workflow, license transition |

## Contributors and architecture

- [Contributing](../CONTRIBUTING.md), [Code of Conduct](../CODE_OF_CONDUCT.md),
  [Security](../SECURITY.md), and [Roadmap](../ROADMAP.md).
- [Development](development.md): builds, tests, extension loading, database fixtures.
- [Technical architecture](TECHNICAL-ARCHITECTURE.md): component and data flows.
- [Localization](localization.md) and [branding compatibility](bypass-rebrand.md).
- [Third-party notices](../THIRD_PARTY_NOTICES.md) and [Apache-2.0](../LICENSE).
- [Open-source readiness audit](open-source-readiness.md): changes and remaining launch gates.

## Maintainer qualification and operations

- [Linux installed-product QA](linux-client-admin-portal-qa.md) and
  [headless product contract](linux-headless-product-contract.md).
- [Windows release QA](windows-release-qa.md) and
  [Windows runner](windows-self-hosted-runner.md).
- [Mac QA handoff](macos-client-qa-handoff.md),
  [current dedicated host runner](macos-host-runner.md),
  [runner authority](macos-self-hosted-runner.md),
  [desktop evidence](macos-production-desktop-evidence.md), and
  [extension evidence](macos-production-extension-evidence.md).
- [Linux runner](linux-self-hosted-runner.md),
  [production stability](production-stability.md), and
  [super-admin operations](super-admin-dashboard.md).

These guides include privileged operations and are not steps every contributor
must execute. Do not copy a maintainer runner setup onto an everyday account.

## Historical evidence and design material

- [v1.0.223 Linux qualification](linux-client-v1.0.223-qualification.md) applies
  only to that release and its named reference lanes.
- [August QA follow-up](qa-report-2026-08-06-follow-up.md) separates source fixes
  from incident closure; some original-device verification remains outstanding.
- [July policy lifecycle release notes](release-notes-2026-07-13-policy-lifecycle.md),
  [July presentation readiness](presentation-readiness-2026-07-09.md), and
  [October main health](main-health-20261015.md) are dated snapshots.
- [Technical requirements](AI_Gateway_TRD.md), `docs/superpowers/`, and `tasks/`
  contain historical targets, plans, and working notes. Their future features,
  performance targets, compliance language, and old status counts are not
  claims about the current release.

For a contradiction, open a documentation issue citing the source or exact
release evidence. Do not silently turn historical qualification into a current
all-platform support claim.
