# Windows release QA on GitHub

The `Windows release QA` workflow runs on a fresh GitHub-hosted Windows VM after every successful tag-push `Release` candidate workflow. Publication-only dispatches do not run QA because they reuse the candidate artifacts and do not upload another `windows-artifacts` bundle. QA can also be started manually with the candidate workflow run ID.

## Codex remediation agent authentication

The follow-up `Codex agent for Windows QA` workflow is an actual Codex coding
agent. When Windows QA fails, it reads the failed step logs and QA artifacts,
checks out the failed commit, diagnoses the problem, edits the repository in a
workspace-write sandbox, runs relevant verification, and publishes a patch for
human review. A separate job without the OpenAI credential opens the pull
request.

Create an OpenAI Platform API key and save it in the GitHub repository as an
Actions secret named `OPENAI_API_KEY`. Do not put this key in a repository
variable, workflow-level environment variable, Windows service environment, or
the self-hosted runner's general environment. The official Codex action exposes
it only through a short-lived API proxy while the agent runs.

In GitHub, also enable **Settings > Actions > General > Workflow permissions >
Read and write permissions** and **Allow GitHub Actions to create and approve
pull requests**. Branch protection should continue to require review and CI
before the generated pull request can merge.

The Windows QA runner itself does not need an OpenAI credential. This separation
prevents the installed application, package scripts, and browser tests from
reading the agent key. It also avoids the unsafe safety mode required to run the
official Codex action directly on Windows.

For a separately managed, trusted VM outside GitHub Actions, prefer a finite-life
Codex access token when the ChatGPT workspace supports one. Inject
`CODEX_ACCESS_TOKEN` only into the Codex service account or persist it with
`codex login --with-access-token`. Otherwise provide `CODEX_API_KEY` only on the
single `codex exec` invocation. Never copy a developer's `~/.codex/auth.json` to
the VM.

## What it validates

1. Downloads the exact `windows-artifacts` produced by the release run.
2. Records SHA-256 and Authenticode evidence.
3. Installs the shipped MSI silently and retains the installer log.
4. Confirms the expected executable is installed.
5. Launches the client in an isolated guest configuration.
6. Verifies local health, first-run setup, and PAC endpoints.
7. Confirms the process stays alive.
8. Uninstalls the MSI and verifies cleanup.
9. Runs Playwright against every public website route.
10. Confirms the published Windows and extension downloads are non-empty.
11. Uploads logs, Playwright reports, traces, screenshots, and videos as GitHub artifacts.

## Repository configuration

Set this Actions repository variable:

- `QA_BASE_URL`: deployed environment to test, for example `https://gateway.bypasslabs.ai`.

The workflow defaults to the production gateway URL when the variable is absent. A manually dispatched run can override it.

When `AZURE_SIGNING_ENABLED` is `true`, the QA script requires a valid Authenticode signature on the MSI.

## Why GitHub-hosted Windows is the default

The WCF client is a windowless process whose user interface is served by its local HTTP dashboard. Its release behavior can therefore be tested without an interactive RDP desktop. A GitHub-hosted runner provides a clean Windows VM for each build, has no retained tenant credentials, and requires no patching or runner maintenance.

Use a persistent self-hosted Windows VM only if QA later requires one of the following:

- RDP-visible mouse and keyboard automation.
- Access to a private tenant or private network.
- Hardware, driver, VPN, Entra-join, or device-management behavior unavailable on GitHub-hosted runners.
- Long-running upgrade tests that must preserve state between releases.

If a self-hosted VM becomes necessary, keep this workflow and replace `runs-on: windows-latest` with a restricted runner group and labels such as `[self-hosted, Windows, X64, webcook-qa]`. Limit that runner group to this repository, do not run untrusted pull-request code on it, and reimage it regularly.


The Bypass Gateway Client rebrand preserves the MSI UpgradeCode, `WCF` install
and registry paths, installation-owner binding and signed publisher. Its renamed
Start Menu shortcut uses a new component GUID and `start_menu_v3_installed` HKCU
marker so late removal of the previous product cannot remove the new shortcut.
Qualification must cover upgrade from the WebCook Client presentation, rollback,
and removal with enrollment, routing and CA ownership preserved.
