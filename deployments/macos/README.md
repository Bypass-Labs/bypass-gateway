# macOS package tooling

The release package installs the universal client at
`/Library/Application Support/WebCook/WCF Client/wcf-client` and exposes
`/Library/Application Support/WebCook/WCF Client/bin/wcf-client` as a stable,
product-owned command. It also installs the protected
`/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall`
removal command, the root-only
`wcf-routing-mutator`, and the
`ai.webcook.wcf-client.routing-broker` root LaunchDaemon. It also installs the
signed `/Applications/WebCook Firewall.app` bundle, presented to the user in
Finder, Launchpad, and Spotlight as **Bypass Gateway Client**. The legacy bundle path
is retained for safe in-place upgrades. The
app has no configuration or secret surface: it validates and directly executes
the fixed protected client with an empty argument vector, removes unsafe WCF
test/override environment variables, and preserves only supported user context.
The package does not
create enrollment, Keychain, proxy, or per-user LaunchAgent state from its root
installer scripts. It records the exact signed-in installation owner in a
root-owned mode-0600 schema-two record, creates protected broker runtime and
journal directories, and loads the broker without changing routing. The
signed-in user enrolls through the local dashboard and explicitly runs
`wcf-client --install`.

`preinstall` runs before payload replacement. It rejects foreign reserved
paths and unsafe privileged parents, accepts the receipt-less v1.0.223 raw
bootstrap only by its pinned SHA-256, recovers any exact protected PAC journal,
quiesces an exact owned LaunchAgent or foreground runtime, proves the profile
lock and both listeners are released, and stops the prior broker before
replacement. A retained partial transaction also quiesces independently
reboot-loaded client and broker combinations after binding their launchd path,
PID, UID, executable, lock/listener, and health identity. `postinstall` records
and revalidates `RecordName`, `UniqueID`,
`NFSHomeDirectory`, and `GeneratedUID`, loads and probes the replacement broker,
preserves a foreground-only config, and transactionally repairs an exact
LaunchAgent. If an exact foreground client crosses the
preinstall-to-payload window, postinstall authenticates its shutdown and proves
the replacement binary owns the profile lock and dashboard listener and reports
the packaged version before succeeding. Failure recovery restores only the
validated owner and loaded/unloaded service intent using the conclusively
current on-disk package generation; it never claims that PackageKit restored
prior bytes or a prior version. If that topology cannot be proved, routing
remains clean and the
root-owned install-transaction marker is retained for an exact retry. Another
user's legacy state, an ambiguous broker, or an unresolved journal is an
explicit failure, never a silent console-user migration.

See the [macOS endpoint client guide](../../docs/macos-client.md) for supported
systems, installation, dashboard enrollment, CA/PAC behavior, LaunchAgent
lifecycle, upgrades, diagnostics, and safe removal. Release QA must follow the
[macOS QA handoff](../../docs/macos-client-qa-handoff.md). The offline
[production extension evidence contract](../../docs/macos-production-extension-evidence.md)
documents the raw sensor/audit/Activity correlation component.
The offline
[production desktop evidence contract](../../docs/macos-production-desktop-evidence.md)
documents exact signed bundle wires, local/admin Activity correlation, and the
controlled-upstream hit/no-hit gate.

For local ad-hoc qualification (also the signing mode used by explicitly
qualified unsigned-alpha candidates; see the [release model](../../docs/releases.md)):

```sh
deployments/macos/build-package.sh \
  --binary bin/wcf-client-macos \
  --version 1.2.3 \
  --output bin/wcf-client-macos-universal.pkg \
  --adhoc
```

Package lifecycle safety checks can be run independently:

```sh
deployments/macos/test-derive-package-version.sh
deployments/macos/test-postinstall-policy.sh
deployments/macos/test-postinstall-lifecycle.sh
deployments/macos/test-install-transaction.sh
deployments/macos/test-uninstall-retry.sh
deployments/macos/test-install-team-pinning.sh
deployments/macos/test-pkgutil-receipt-contract.sh
deployments/macos/test-app-launcher.sh
deployments/macos/test-smoke-cleanup-recovery.sh
deployments/macos/test-smoke-pristine-refusal.sh
python3 deployments/macos/test-smoke-safety-contract.py
python3 -m unittest scripts.qa.test_macos_routing_watchdog
python3 -m unittest scripts.qa.test_macos_production_extension_evidence
```

Public builds use `--developer-id` with separate Developer ID Application and
Developer ID Installer identities and an explicit `--team-id`. Release CI reads
the approved ten-character team from the `APPLE_TEAM_ID` repository variable
and refuses a tagged build unless both identities belong to that team. The
exact resulting package must then pass Apple notarization, stapling, Gatekeeper
assessment, and the native product journey before publication.

The download installer also fails closed on signer identity. Set
`WCF_APPLE_TEAM_ID` to that same approved team when invoking
[`scripts/install.sh`](../../scripts/install.sh); it verifies both the package's
Developer ID Installer certificate and the installed application's
`TeamIdentifier` before accepting the installation.

An ad-hoc package is for local diagnostics only. It cannot satisfy public
signing, notarization, production-enrollment, native-validation, or release
gates.

## Qualification attestations

`validate-qualification.py` emits only `native` assurance for an ad-hoc local
package or `candidate` assurance for the exact Developer ID/notarized package.
It cannot emit release assurance. A candidate attestation requires the native
mock journey to pass while production enrollment, Safari, true prior-version
upgrade, and full parity remain explicitly false.

Native qualification also consumes the exact release-shaped
`wcf-sensor-chrome.zip` and its expected extension version. The v2 native
attestation binds that ZIP's SHA-256 and version to two real, isolated Google
Chrome profiles installed through a scoped CDP bootstrap followed by the normal
Developer mode **Reload** button. A bootstrap-only install is transient and does
not qualify; the subsequent browser launches omit the bootstrap flag and every
extension-loading flag. It accepts
only the complete 242-case browser matrix, 170 extension usage events, 384
sensor events, signed-policy refresh, restart restoration, cleanup, and a
sanitized evidence record. Google Chrome command-line extension-loading flags
are not qualification evidence. The final publication job re-hashes the
candidate-run ZIP against this attestation before `version.json` may report
extension `native_validation=passed`.

The native harness does not pass mutable caller-owned files to Installer or a
privileged interpreter. It binds privilege-controlling helpers to their source
commit, copies the package, extension, hosts helper, controlled upstream, and
routing watchdog into an identity-bound root-owned `/private/var/tmp` stage,
verifies every published hash, and bookends the package hash at each install.
Cleanup removes only that exact allowlisted stage inventory.

On a pre-provisioned disposable GUI Mac, the native harness can set
`WCF_MACOS_SAFARI_WEBDRIVER=1` to run the shipping-Safari W3C phase and emit
`safari-attestation.json`. The phase never enables Remote Automation itself and
does not accept insecure certificates.

Production, true-prior-upgrade, and native support-matrix QA run after
downloading that immutable candidate. Each authority signs its exact bounded
attestation with a distinct managed QA key. The production attestation binds
five files in its sanitized bundle: `manifest.json`, `cases.json`, the desktop
Activity import receipt, the extension import receipt, and the production
routing-watchdog summary. The prior-upgrade and lab attestations bind their
manifest plus `lifecycle.json` or `cases.json`. The protected workflow imports
and retains those exact bytes; a digest assertion without the referenced file
cannot qualify a release.

QA public-key fingerprints are not environment inputs. They are independent,
reviewed source in `qa-authority-pins.json`. Its deliberate placeholders make
publication fail closed until security reviewers replace them with the real
SHA-256 values in a reviewed candidate commit. Never invent a fingerprint or
set one from the same environment that supplies the public key.

```sh
deployments/macos/aggregate-qualification.py \
  --package wcf-client-macos-universal.pkg \
  --expected-version "$VERSION" \
  --extension-zip wcf-sensor-chrome.zip \
  --expected-extension-version "$EXTENSION_VERSION" \
  --expected-build "$SOURCE_COMMIT" \
  --source-commit "$SOURCE_COMMIT" \
  --native-attestation candidate-qualification.json \
  --safari-attestation safari-attestation.json \
  --production-attestation production-attestation.json \
  --production-signature production-attestation.sig \
  --production-public-key production-qa-public.pem \
  --production-evidence-dir production-evidence \
  --prior-upgrade-attestation prior-upgrade-attestation.json \
  --prior-upgrade-signature prior-upgrade-attestation.sig \
  --prior-upgrade-public-key upgrade-qa-public.pem \
  --prior-upgrade-evidence-dir prior-upgrade-evidence \
  --lab-matrix-attestation lab-matrix-attestation.json \
  --lab-matrix-signature lab-matrix-attestation.sig \
  --lab-matrix-public-key lab-matrix-qa-public.pem \
  --lab-matrix-evidence-dir lab-matrix-evidence \
  --authority-pins deployments/macos/qa-authority-pins.json \
  --support-matrix deployments/macos/macos-support-matrix.json \
  --managed-rule-corpus \
    internal/detection/rules/builtin/testdata/managed-rule-corpus.json \
  --write-attestation release-qualification.json
```

The production bundle contains exactly `manifest.json`, `cases.json`,
`desktop-activity-import.json`,
`macos-production-extension-import-receipt.json`, and
`routing-watchdog-summary.json`. The lab-matrix bundle contains exactly
`manifest.json` and `cases.json`; the prior-upgrade bundle contains exactly
`manifest.json` and `lifecycle.json`. The aggregator rejects missing, extra,
symlinked, oversized, duplicate-field, or hash-mismatched inputs. It also
requires the desktop and extension receipts to bind the same production JWKS,
reconstructs the extension fragment and signed 51/7 rule inventory, and
requires the watchdog's production-only `all_plus_exclusions` proof with eight
logical DIRECT, six live HTTPS, eight boundary PROXY, Activity-absence,
authenticated-finish, and cleanup evidence. It then recomputes candidate identity, the reviewed
managed-corpus hash and exact 51-positive/51-near-miss coverage, seven custom
positive/negative pairs, unique request/browser/case/action IDs, application
and routing mode counts, custom lifecycle ordering, two distinct production
extension profiles with the exact 121+9 receipt matrix each, unique
extension/desktop evidence IDs, independently derived 170 usage and 384 sensor
events, and the complete ordered
upgrade lifecycle with preserved hashed enrollment/configuration/CA/policy
identity. The separate lab component must cover every required case in
`macos-support-matrix.json` with native OS/architecture identity, both account
classes, browser versions, witnessed lifecycle recovery, explicit standard-user
authorization, and disposable isolated-host activation of native `ai_only` and
`all`. Standard-user routing evidence uses
`routing_broker_owner_authorized=true` only when the installed root broker
authenticates the recorded owner UID/`GeneratedUID` and commits the native
SystemConfiguration PAC transaction; it is not evidence of a user
`networksetup` authorization grant. Counts in payload, manifest, and signed
attestation must agree.
The production v3 extension rows must use `traffic_surface=chrome_extension`
and Admin Activity `source=extension`; desktop Chrome/PAC Activity reported as
`source=macos` cannot satisfy the extension gate.

The exact schemas and bounds are constants next to `PRODUCTION_FIELDS`,
`PRIOR_UPGRADE_FIELDS`, and `LAB_MATRIX_FIELDS` in the aggregator and are
exercised with complete fixtures plus negative cases in
`test_aggregate_qualification.py`. These JSON
files may contain only the defined IDs, booleans, counts, package metadata, and
one-way identity hashes. Never include a QA private key, App ID, token,
credential, prompt/response, host/path content, client configuration, or CA
private material.

macOS is an alpha, opt-in release platform. A false or missing repository
variable `MACOS_RELEASE_ENABLED` excludes macOS from candidate builds, stable
release success criteria, published assets, and `version.json`; Windows, Linux,
and the Chrome extension still use the normal immutable two-run publication
flow. Setting `MACOS_RELEASE_ENABLED=true` restores every Apple signing,
notarization, native QA, and protected-environment gate below—none are weakened
or bypassed.

When macOS publication is enabled, its release automation is deliberately
two-run. A tag push builds and retains the notarized candidate plus its native
and Safari attestations for 30 days but never publishes it. After QA downloads
that exact candidate, completes
the production-enrollment, true-prior-upgrade, and required native lab-matrix
journeys, and installs the signed attestations in the protected `macos-production-qualification` GitHub
Environment, an authorized operator manually dispatches the **Release**
workflow with the exact numeric
`candidate_run_id` and `release_tag`. The publish run verifies the prior run,
tag, source, run attempt, package hash, Apple team/identities, Gatekeeper,
stapled ticket, current Accepted notarization record, and all three detached QA
signatures before it reuses the candidate bytes. The candidate commit must
still be the exact current `main` commit. Candidate and publish phases compare
the proposed strict version against every repository semver tag, every
published GitHub release, and R2 `latest/version.json`; missing or malformed
authority data fails closed once any prior release exists. The candidate-run
creation date supplies the byte-stable manifest date, so a recoverable rerun
can reproduce the same `version.json`.

The first macOS package candidate, `1.0.224`, is the reviewed packaging
bootstrap. Its prior-upgrade
evidence must describe the official unsigned, Gatekeeper-rejected raw
`v1.0.223` binary truthfully and repeat the exact object in
`prior-release-bootstrap.json`; pass that file through
`--prior-release-bootstrap` in both aggregate validations. The protected
workflow independently downloads the official asset and reverifies its pinned
tag, commit, filename, size, SHA-256, universal architectures, reported
version, absent code signature, and rejected Gatekeeper state. The bootstrap
is rejected for every later candidate, which requires a lower Developer
ID/notarized `.pkg`.

R2 tag objects use conditional create and byte reverification. Manual
publication is globally serialized across versions, and the workflow keeps a
new GitHub release as a recoverable draft until the immutable R2 set is exact.
It revalidates current `main`, GitHub release authority, and R2 authority
immediately before and after making that draft public, immediately before the
`latest/version.json` ETag compare-and-swap, and after the CAS. Drift before the
CAS leaves the version marker unchanged, safely permits immutable tag objects
to remain orphaned, and returns a release made public by this run to draft when
its exact workflow ownership is still provable. Drift first observed after the
CAS fails the run and re-drafts that exact release when safe, but the committed
R2 marker then requires operator reconciliation.

R2 and GitHub do not provide an atomic transaction with a concurrent merge.
Required reviewers must freeze `main`, tag/release authority, and every other
release-bucket writer from final approval through the post-CAS verification.
The repeated checks detect and contain practical drift windows; they do not
claim impossible merge atomicity. Bucket policy must deny writes to release and
`latest/` keys from every principal except this protected workflow role.
Consumers remain fail closed by validating the latest marker/checksums and then
fetching the immutable tag prefix.

Concretely, `scripts/install.sh` with `WCF_VERSION=latest` requires Python 3,
strictly parses `latest/version.json`, resolves one immutable tag, requires the
tag's `version.json` to be byte-identical and checksummed, and reads the package
and checksum file only from that tag prefix. It rechecks the pointer before
installation and binds the package/binary/receipt version to the resolved tag.
An explicit strict `WCF_VERSION=vMAJOR.MINOR.PATCH` keeps the direct immutable
tag behavior. The download dashboard still samples mutable marker and checksum
keys; while a new checksum file is staged before the CAS, its marker-digest and
immutable-prefix checks deliberately return metadata unavailable. That brief
fail-closed window cannot expose staged payloads.

Repository configuration for that flow includes
`MACOS_RELEASE_ENABLED=true`; `MACOS_SAFARI_QUALIFICATION_ENABLED=true`;
the `webcook-macos-release` label on the isolated active-GUI self-hosted Mac
described in
[`../../docs/macos-self-hosted-runner.md`](../../docs/macos-self-hosted-runner.md);
the Apple variables/secrets listed in the QA handoff; and the environment
public keys, signed-attestation secrets, and exact evidence-file secrets listed
there. The workflow pins `self-hosted`, `macOS`, `ARM64`, and
`webcook-macos-release` in reviewed code and has no `macos-latest` fallback. It
also requires repository variables
`R2_ENABLED=true` and `RELEASE_PUBLISH_ENABLED=true` plus repository secrets
`R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `CF_ACCOUNT_ID`. Those R2
values must be available to both tagged candidate authority checks and the
publication job, so configuring them only on the
`macos-production-qualification` environment is insufficient. A false or
missing `RELEASE_PUBLISH_ENABLED` silently skips the manually dispatched jobs;
a false or missing `R2_ENABLED`, or absent R2 secret, fails the applicable
authority/storage check closed. The independently reviewed fingerprints live
only in the candidate source file. Because the retained candidate is a complete
cross-platform release set, a tag also requires `AZURE_SIGNING_ENABLED=true`
and the configured Azure Trusted Signing endpoint, account, profile, tenant,
client ID, and client secret; an unsigned Windows artifact cannot enter a
candidate that may later be published. Never place any QA private signing key
in GitHub.

Uninstall as the recorded installation owner so owned PAC, environment, CA
trust, enrollment, policy cache, and LaunchAgent state are removed while the
broker and recovery helper are still available:

```sh
wcf-client-uninstall
```

The uninstaller takes one bounded administrator authorization to read protected
owner/recovery state and remove package-owned files. It validates the caller's
live `GeneratedUID`, recovers and probes the broker, proves the root-only
journal absent, and stops the exact system service before removing any recovery
tool. It intentionally stops and retains the binary, mutator, LaunchDaemon,
owner record, and direct uninstaller if routing, trust, broker, or journal state
cannot be reconciled. All checked lifecycle releases precede deletion of the
direct uninstaller, which is the final fallible removal boundary. Do not delete
the binary or `~/.wcf` first; those contain
the exact ownership evidence needed for a safe retry.
