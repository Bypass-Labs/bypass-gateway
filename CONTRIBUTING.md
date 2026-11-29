# Contributing to Bypass Gateway

Bug reports, documentation, reproducible tests, accessibility and localization
improvements, provider fixtures, and code contributions are welcome. Start with
the [README](README.md), [known limitations](docs/known-limitations.md), and
[roadmap](ROADMAP.md). Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Choose the right channel

- Report reproducible bugs through [Issues](https://github.com/Bypass-Labs/bypass-gateway/issues).
- Use [Discussions](https://github.com/Bypass-Labs/bypass-gateway/discussions) for setup
  questions and proposals. An issue is optional for a small, obvious fix;
  discuss substantial behavior or architecture changes before implementing them.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
- Contact the maintainers at **opensource@bypasslabs.ai** for community matters.

Search existing reports first. Include the version or commit, platform and
architecture, installation method, expected behavior, actual behavior, and a
minimal reproduction. Never attach credentials, enrollment material, private
conversations, production database exports, or unredacted browser captures.

## Local development

Fork the repository, branch from `main`, and follow the tested commands in
[Development](docs/development.md). The Go module and installed `wcf-*`
identifiers are compatibility contracts; do not rename them for branding.

Enable the repository's secret-scanning hook before committing:

```sh
git config core.hooksPath .githooks
```

The hook scans staged changes with Gitleaks. Install Gitleaks v8.30.1 or have Go
available for the pinned fallback. CI also scans each new commit, so adding a
credential and deleting it in a later commit still fails. Use environment
variables or the documented credential store for real provider keys. Examples
and tests must use clearly synthetic values. If a real key is committed, revoke
it immediately and report it privately; deleting a file does not remove history.

Keep a PR focused. Explain the problem and resulting behavior, add a regression
test for a behavioral fix, and update the relevant user documentation. Include
negative cases for authorization, tenant isolation, routing, trust, and policy
changes. Documentation-only changes need link, command, and factual checks;
they do not need artificial tests that repeat the prose.

## Checks and review

Run checks appropriate to the affected component and record the commands and
results in the PR. The [development guide](docs/development.md#checks) lists Go,
web, extension, database, and native-platform checks. A cross-compiled binary
does not prove that installation, routing, browser capture, or cleanup works on
the target OS. Distinguish fixture coverage from native and live-provider tests.

The original maintainers — @akifev99, @drawrowfly, and @stepanbrown — own every
path through [CODEOWNERS](.github/CODEOWNERS). Changes to `main` require approval
from at least one of them and the required CI checks. New commits dismiss stale
approvals; the latest push must be approved by another maintainer. Administrators
are subject to the same protection.

Maintainers review correctness, security boundaries, compatibility, tests, and
documentation before merging. Required repository checks apply; there is no
promised review SLA, fixed two-reviewer rule, or requirement to commit an agent
planning file. `CLAUDE.md` and `tasks/` record internal workflows and are not
additional contribution requirements.

### Fork CI and privileged runners

The current upstream CI deliberately excludes fork PR code from the project's
self-hosted runners. A skipped workflow on a fork is **not a passing test**.
Run the local checks and attach their results. Maintainers must inspect the
change before importing it into a trusted branch for the required upstream
checks. The repository's reusable CI workflow is pinned to upstream `main`;
forks do not inherit permission to use the project's runner groups.

Do not add `pull_request_target` execution of contributor code, expose secrets
to fork builds, or relax the privileged release-runner allowlists to make a PR
green. An isolated, unprivileged fork-CI lane is tracked in the roadmap.

## Licenses and provenance

Contributions intentionally submitted for inclusion are under Apache-2.0,
consistent with section 5 of [LICENSE](LICENSE), unless explicitly stated
otherwise and agreed by the maintainers. Submit only work you are authorized
to contribute. Identify copied or adapted third-party material and preserve
its license and attribution. Do not replace an upstream copyright notice with
the project's name. No separate CLA or DCO sign-off is currently required.

For dependency changes, update the relevant lockfile and
[third-party notices](THIRD_PARTY_NOTICES.md). Explain why the dependency is
needed. AI-assisted contributions have the same review, licensing, security,
and test requirements as any other contribution; authors remain responsible
for the submitted result.

## Releases and governance

The project is maintained by Bypass Labs. Maintainers decide scope and merge
changes; material design decisions belong in a linked issue or discussion.
Publishing desktop artifacts is a separate, privileged workflow with exact
candidate qualification. A merged PR is not proof that a new installer has
shipped. See [Releases](docs/releases.md) for the evidence and version model.
