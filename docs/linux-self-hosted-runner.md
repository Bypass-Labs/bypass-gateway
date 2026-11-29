# Self-hosted Linux CI runner

The Hetzner Linux worker is an organization-scoped GitHub Actions runner in
the `webcook-ci-linux` runner group. It is dedicated to build, test, package,
browser, extension, and deployment-validation work for `Bypass-Labs/bypass-gateway`.
It is not a production deployment host.

## Authorization boundary

The organization runner group must remain configured with:

- repository access limited to `Bypass-Labs/bypass-gateway`;
- public-repository access enabled only for that selected repository; and
- workflow access limited to:
  - `Bypass-Labs/bypass-gateway/.github/workflows/ci-engine.yml@refs/heads/main`
  - `Bypass-Labs/bypass-gateway/.github/workflows/deploy.yml@refs/heads/main`

`.github/workflows/ci.yml` is the build and test entrypoint. It calls the
reviewed reusable workflow at `main`; all runner jobs are defined directly in
that allowlisted workflow. The reusable workflow rejects unrelated events and
fork pull requests before GitHub allocates the runner.

`public-downloads-production-smoke.yml` also calls `ci-engine.yml@main`. Its
secret-free browser job runs only after a successful main-branch `Deploy demo`
or `Release` run. The four required CI jobs skip these completion events, and
the public-download job skips ordinary push and pull-request events. Before
installing dependencies or running the browser checks, it verifies the source
SHA from the completed run is the checked-out commit and an ancestor of
`origin/main`. This uses the existing workflow allowlist without broadening
runner-group access.

The custom `hetzner-ci` label is retained for OS routing. It is not the
authorization boundary.

## Registration

Register from the dedicated non-root `actions` account using a short-lived
organization registration token:

```bash
cd /opt/actions-runner
./config.sh \
  --url https://github.com/Bypass-Labs \
  --token "$RUNNER_REGISTRATION_TOKEN" \
  --runnergroup webcook-ci-linux \
  --name webcook-hetzner-ci-01 \
  --labels hetzner-ci \
  --work _work \
  --unattended \
  --replace
```

Keep GitHub's default `self-hosted`, `Linux`, and `X64` labels. Do not use
`--no-default-labels`.

The runner host must not contain production deployment credentials, signing
credentials, or the demo server's environment. Production deployment remains
on the separately registered `demo-server` runner. The authenticated
`super-admin-production-smoke.yml` check also runs there, after a successful
main deployment, so production login credentials never enter the Linux CI
worker. Both production smoke workflows use self-hosted capacity and do not
require GitHub-hosted runner billing.
