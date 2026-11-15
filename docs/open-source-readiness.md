# Open-source readiness audit

Audit date: 2026-11-15. Product baseline: source `9dca39f` and release `v1.0.273`.
This document records source/documentation readiness separately from permission
to expose the repository's existing history. No desktop release or repository
visibility change is part of this documentation update.

## Completed in this update

| Area | Result |
| --- | --- |
| README | Replaced the long pitch/status dump with component and sequence diagrams, endpoint coverage, working quick starts, supported artifacts, and contribution links |
| Feature accuracy | Removed fixed code/test counts, universal capture/injection-prevention claims, unfounded compliance/KMS claims, and incorrect absent-PII-redaction claims |
| Current limits | Documented daemon API/streaming/shared-state limits, endpoint coverage, default Activity capture, Mac alpha, Windows owner restrictions, Linux/provider gaps, and unresolved historical QA |
| License | Owner selected Apache-2.0; Bypass Labs attribution and `opensource@bypasslabs.ai` contact; canonical LICENSE and NOTICE added |
| Consistency | npm metadata, Windows installer terms/company display, RPM metadata, and OCI labels align with the selected license; technical trust/upgrade identities remain compatible |
| Third-party attribution | Retained license/notice texts for 36 linked Go modules, Go runtime/vendor material, and bundled fonts; reproducible notice/resource generators added |
| Future distributions | Native packages/installer resources, extension ZIP, container images, and release-sidecar files carry canonical notices; existing immutable releases are not replaced |
| Community | Contribution, security, conduct, roadmap, issue/PR forms, and Q&A/Ideas discussion templates; repository Discussions enabled |
| Source hygiene | Current-tree scan passed; historical scanning covers locally available refs and retains redacted findings for maintainers |

The documentation distinguishes current contracts, dated release evidence, and
design targets. The original QA report is not described as fully closed, and
cross-build/package checks are not called full native platform qualification.

## Publication gates still requiring disposition

### Historical credentials — blocks making the existing history public

The history scan found four matches: two synthetic test/demo examples and two
apparent hard-coded credentials in old application code. They are absent from
the audited current tree. Revocation has **not** been established. Credential
values and detailed incident evidence are intentionally not reproduced here.

Before changing repository visibility, maintainers must establish revocation
of the affected credentials and select a publication strategy: sanitize all
history/refs to be exposed, or publish a reviewed clean-history source snapshot.
Review tags, old release/source archives, PR refs, attachments, and hosted caches
as well as the default branch. A clean current-tree scan is not sufficient.

Rewriting history changes commit/tag identities and can invalidate references
in signed qualification/provenance records. Do not silently rewrite release
history or force-push `main` as a documentation fix. Preserve the private audit
record and coordinate the publication/migration explicitly.

### Rights and asset review

The selected project license does not relicense third-party code or fonts.
Maintainers must have authority to publish contributed code and any included
design material, fixtures, screenshots, and branding. A dependency notice scan
does not establish ownership of every historical asset or constitute a legal
compatibility determination. Retain upstream notices and review newly introduced
dependencies/build tags and external runtime images separately.

### Public-project operations

The email reporting path is documented. GitHub private vulnerability reporting
must be enabled and checked after the repository becomes public; it was not
available through the repository API while private. Review the resulting
repository permissions and notification routing during that transition.

Fork code remains excluded from trusted self-hosted/native runners. The documented
contributor path uses local checks and maintainer-reviewed admission to a trusted
branch. An isolated fork-CI lane is planned; opening the repository must not expose
existing privileged runners or secrets to arbitrary contributor code.

## Validation scope

Validation for this change includes source builds, the scripted demo and daemon
allow/block quick starts, Markdown links, rendered Mermaid diagrams, npm lockfile
consistency, generated notices, package structure, and existing workflow/packaging
contracts. Current-tree and historical secret scans have different outcomes as
described above. No test in this audit proves that every provider transport,
historical QA incident, or production compliance requirement is satisfied.
