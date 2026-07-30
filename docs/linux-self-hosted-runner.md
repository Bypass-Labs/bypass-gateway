# Self-hosted Linux CI runner

The Hetzner Linux worker is an organization-scoped GitHub Actions runner in
the `webcook-ci-linux` runner group. It is dedicated to build, test, package,
browser, extension, and deployment-validation work for `webcook-ai/walter`.
It is not a production deployment host.

## Authorization boundary

The organization runner group must remain configured with:

- repository access limited to `webcook-ai/walter`;
- public-repository access disabled; and
- workflow access limited to:
  - `webcook-ai/walter/.github/workflows/ci-engine.yml@refs/heads/main`
  - `webcook-ai/walter/.github/workflows/deploy.yml@refs/heads/main`

`.github/workflows/ci.yml` is the event-facing entrypoint. It calls the
reviewed reusable workflow at `main`; all runner jobs are defined directly in
that allowlisted workflow. The reusable workflow rejects unrelated events and
fork pull requests before GitHub allocates the runner.

The custom `hetzner-ci` label is retained for OS routing. It is not the
authorization boundary.

## Registration

Register from the dedicated non-root `actions` account using a short-lived
organization registration token:

```bash
cd /opt/actions-runner
./config.sh \
  --url https://github.com/webcook-ai \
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
on the separately registered `demo-server` runner.
