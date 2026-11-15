# macOS client QA handoff

> This is the **production-parity** target. The separate unsigned-alpha lane
> can publish after exact-candidate native qualification without Developer ID
> signing/notarization. [v1.0.273](releases.md) passed that native alpha gate;
> it did not establish every production gate below. Do not turn this checklist
> into a signing requirement for the explicitly labeled alpha lane.

This is the release-acceptance checklist for bringing the macOS endpoint client
to Windows functional parity. It covers the exact signed and notarized package,
native macOS behavior, the admin portal, and enrollment into a dedicated
production QA organization.

Nothing in this checklist records a current pass. Check a gate only when its
evidence is bound to the exact candidate package. Unit tests, an ad-hoc package,
a successful install, or a mock-gateway run cannot be substituted for the
signed-package and production gates.

## Change control and production safety

- [ ] Use only the approved, long-lived macOS QA account and dedicated QA
  organization. Do not create a new production tenant for each run; production
  account and organization deletion is not a supported cleanup mechanism.
- [ ] Obtain explicit approval for the test window, controlled upstream domain,
  policy mutations, device enrollment, and final device revocation.
- [ ] Confirm that no customer users, devices, roles, policies, applications,
  or Activity data share the QA tenant.
- [ ] Export or record the QA tenant's starting policy revision, application
  state, device configuration, role assignments, and active custom-rule list.
  Immutable history will remain even after settings are restored.
- [ ] Use synthetic prompts and identifiers only. Never send real credentials,
  source code, PII, customer content, or a live AI-provider key.
- [ ] Use an organization-controlled deterministic HTTPS upstream. If one is
  not available, block the production traffic gate rather than sending the
  corpus to public AI services.
- [ ] Store the production-QA account password and App ID only in an approved secret store
  such as macOS Keychain. Do not write them to the repository, shell history,
  command-line arguments, temporary files, process environment, screenshots,
  logs, or the evidence bundle.
- [ ] Use the local dashboard for production enrollment. The CLI
  `--enroll-only --app-id ...` path is allowed for disposable mock automation,
  not this production gate.
- [ ] Test the protected fleet-default parity path using a synthetic App ID in
  an exact root:wheel mode-`0600`, ACL-free, single-link
  `/Library/Managed Preferences/ai.webcook.wcf-client.plist` separately. A
  standard mode-`0644` configuration-profile output is unsafe and must be
  rejected; the production-QA App ID must never enter this fixture. Prove unsafe
  or malformed domains are ignored atomically, existing or partial
  credential-bound local enrollment wins, a partial target is completed only
  when its populated identifier matches the same managed identifier, and a
  foreign local URL never receives the managed App ID. Reject Tenant URL-only
  and App ID-only enrollment profiles atomically, along with unknown-key and
  type-confused domains. Prove an UpdateCheck-only profile and explicit guest
  and self-serve mode preservation. Prove
  `UpdateCheck=false` or `0` disables checks without `true`/`1` clearing
  another opt-out. Do not use this path for the production enrollment gate,
  which remains local-dashboard enrollment.

The production Activity view is a bounded recent-event buffer. Capture and
sanitize evidence as each phase completes. Do not restart the production
gateway as part of client QA.

### One-time production QA tenant setup

Reuse an existing approved QA tenant when possible. If none exists, one
authorized owner creates a single account through the production portal's
native signup flow using a controlled functional mailbox, completes required
verification, and provisions an organization named clearly for macOS client
E2E testing. Generate a unique password, place it directly in the approved
credential store, and do not print or persist it elsewhere.

Before client enrollment, confirm the account has the administrator capability
needed to view enrollment credentials and publish policy; establish a recovery
owner under the organization's normal access policy; create a dedicated QA
role; and configure only approved deterministic application/upstream domains.
Record the opaque tenant identity and baseline revision, but not the App ID.
This is persistent test infrastructure: do not create another account after an
ambiguous response without first checking whether the original operation
succeeded, and do not plan on account or organization deletion at teardown.

## Candidate identity and release prerequisites

Record these values at the start and reject any later mismatch:

| Field | Required value/evidence |
|---|---|
| Version and tag | Strict `X.Y.Z` and corresponding `vX.Y.Z` tag |
| Source | Full commit SHA; clean release worktree |
| Package | Exact `wcf-client-macos-universal.pkg` path, byte size, and SHA-256 |
| Chrome extension | Exact `wcf-sensor-chrome.zip` SHA-256, root MV3 manifest version, and extension version from the same candidate run |
| Binary | Installed binary SHA-256; `arm64` and `x86_64` slices only; both target macOS 12.0 |
| Signing | Expected Developer ID Application identity on the binary and Developer ID Installer identity on the package |
| Notarization | Accepted submission for the same package and a valid stapled ticket |
| Manifest | Schema 4; exact package membership, checksum, qualification checksum, `apple_notarized`, and native-validation result |
| QA inputs | Commit or SHA-256 for the native harness, corpus, mock gateway, and controlled upstream fixture |

macOS is an alpha, opt-in release platform. With `MACOS_RELEASE_ENABLED` false
or absent, tagged candidates and stable publication omit macOS without blocking
Windows, Linux, or the Chrome extension. macOS artifacts are not listed in the
stable manifest in that state. When macOS is enabled, its tagged build and
publication fail closed unless all Apple release configuration exists:

- repository variable `MACOS_RELEASE_ENABLED=true`;
- repository variable `APPLE_SIGNING_ENABLED=true`;
- repository variable `MACOS_SAFARI_QUALIFICATION_ENABLED=true`;
- a dedicated active-GUI Apple-silicon runner carrying the
  `webcook-macos-release` label. The workflow pins `self-hosted`, `macOS`,
  `ARM64`, and that custom label in reviewed code; it never falls back to
  `macos-latest`;
- repository variable `APPLE_TEAM_ID`, set to the approved ten-character team;
- variables `APPLE_APPLICATION_IDENTITY` and
  `APPLE_INSTALLER_IDENTITY`;
- secrets `APPLE_APPLICATION_P12_B64` and
  `APPLE_APPLICATION_P12_PASSWORD`;
- secrets `APPLE_INSTALLER_P12_B64` and
  `APPLE_INSTALLER_P12_PASSWORD`; and
- secrets `APPLE_NOTARY_KEY_P8_B64`, `APPLE_NOTARY_KEY_ID`, and
  `APPLE_NOTARY_ISSUER_ID`.

The tag run always retains the immutable stable-platform candidate set and adds
the macOS candidate only when explicitly enabled. It fails before Windows
signing unless `AZURE_SIGNING_ENABLED=true`, the
`AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, and `AZURE_SIGNING_PROFILE`
repository variables are populated, and the `AZURE_TENANT_ID`,
`AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` repository secrets are available.
This prevents a later publish run from consuming an unsigned Windows artifact
alongside the qualified macOS package.

The native harness installs packages and exercises system trust and routing.
Run the self-hosted worker inside a dedicated macOS VM on Apple hardware, not
directly in a macOS installation that also carries unrelated workloads. Follow
the provisioning, smoke-test, cleanup, and incident procedures in
[`macos-self-hosted-runner.md`](macos-self-hosted-runner.md).

The R2 release authority is also mandatory. Configure these as repository (or
organization) values available to both the tagged candidate run and the
separate publication job, not only as secrets on the protected macOS
qualification environment:

- repository variables `R2_ENABLED=true` and
  `RELEASE_PUBLISH_ENABLED=true`; and
- repository secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and
  `CF_ACCOUNT_ID`.

If `RELEASE_PUBLISH_ENABLED` is not exactly `true`, GitHub evaluates the manual
qualification and publication job conditions as false and skips them. If
`R2_ENABLED` is not exactly `true`, or any R2 secret is absent, the candidate
authority or publication storage check fails closed. Scope the R2 principal to
read the authoritative release state and to conditionally create immutable tag
objects or update the reserved `latest/` keys only from this release workflow.

Create the `macos-production-qualification` GitHub Environment with required
reviewers and restrict it to authorized release refs. Configure these
environment values only after QA has tested the immutable candidate run:

- secrets `MACOS_PRODUCTION_ATTESTATION_B64` and
  `MACOS_PRODUCTION_ATTESTATION_SIG_B64`;
- secrets `MACOS_PRODUCTION_EVIDENCE_MANIFEST_B64` and
  `MACOS_PRODUCTION_EVIDENCE_CASES_GZIP_B64`;
- secrets `MACOS_PRODUCTION_DESKTOP_IMPORT_B64`,
  `MACOS_PRODUCTION_EXTENSION_IMPORT_B64`, and
  `MACOS_PRODUCTION_WATCHDOG_SUMMARY_B64`;
- secrets `MACOS_PRIOR_UPGRADE_ATTESTATION_B64` and
  `MACOS_PRIOR_UPGRADE_ATTESTATION_SIG_B64`;
- secrets `MACOS_PRIOR_UPGRADE_EVIDENCE_MANIFEST_B64` and
  `MACOS_PRIOR_UPGRADE_EVIDENCE_LIFECYCLE_B64`;
- secrets `MACOS_LAB_MATRIX_ATTESTATION_B64` and
  `MACOS_LAB_MATRIX_ATTESTATION_SIG_B64`;
- secrets `MACOS_LAB_MATRIX_EVIDENCE_MANIFEST_B64` and
  `MACOS_LAB_MATRIX_EVIDENCE_CASES_GZIP_B64`; and
- variables `MACOS_PRODUCTION_QA_PUBLIC_KEY_B64` and
  `MACOS_UPGRADE_QA_PUBLIC_KEY_B64`, plus
  `MACOS_LAB_MATRIX_QA_PUBLIC_KEY_B64`.

The three QA private keys remain outside GitHub and outside every evidence
bundle. Public-key fingerprints are not environment values: security reviewers
must commit the real, independently obtained SHA-256 values to
`deployments/macos/qa-authority-pins.json` before cutting the candidate. The
checked-in placeholders deliberately block publication. Do not invent values
or copy a fingerprint from the same protected environment that supplies its
public key. Production, prior-upgrade, and native lab-matrix evidence use three
distinct authority keys; one key cannot authorize multiple gates.

### Sanitized external release evidence

Production QA supplies a directory containing exactly `manifest.json`,
`cases.json`, `desktop-activity-import.json`,
`macos-production-extension-import-receipt.json`, and
`routing-watchdog-summary.json`; prior-upgrade QA supplies exactly
`manifest.json` and `lifecycle.json`; native lab QA supplies exactly
`manifest.json` and `cases.json`. Encode each file's exact bytes separately
into the environment values above. The workflow does not accept a claimed
digest without the file and retains every exact file with release
qualification. Keep the raw watchdog JSONL, desktop/extension captures, and
extension private map in approved private QA storage; only their bound digests
enter the sanitized bundle.

The repository includes one deliberately offline production-evidence
component: `scripts/qa/macos-production-extension-evidence.py` correlates raw
two-profile extension uploads with complete durable audit and Admin Activity
captures, then emits the sanitized `extension_profiles` fragment, a separate
private raw-ID map, and the 49-field import receipt consumed by the release
aggregator. Its capture contract is documented in
`docs/macos-production-extension-evidence.md`. It does not enroll a production
device, mutate policy, construct the native/lifecycle portions of `cases.json`,
or sign an attestation. The independent production QA authority must construct
the remaining records from observed sanitized results, review the exact JSON
bytes, and sign the attestation that binds them. Do not synthesize passing
records from expected values or reuse the unit-test fixture. The complete v3
producer contract and hash canonicalization are documented in
`deployments/macos/qualification-evidence-v3.md`.

Because both the production v3 payload and 20-case lab payload are larger than
a safely base64-encoded GitHub secret, gzip the exact `cases.json` bytes before
base64 encoding those two inputs. The workflow strictly decodes at most 33 KiB
of compressed data and at most 256 KiB of production JSON or 64 KiB of lab
JSON, then verifies the SHA-256 of the reproduced JSON bytes against the signed
attestation and manifest. Compression metadata is not evidence; the exact
decompressed bytes are retained and revalidated.

The signed attestation names `manifest.json` and its raw file SHA-256, and also
names the payload and its raw SHA-256. The manifest repeats candidate identity
and binds the payload SHA-256. Production manifest, payload, and attestation
must agree on policy/bundle and hashed tenant/device identity plus every count.
Their qualification contracts are respectively
`macos_production_enrollment_v3`, `macos_production_e2e_manifest_v3`, and
`macos_production_e2e_cases_v3`.

The existing `browsers` rows prove desktop traffic through the native PAC. A
Chrome row or Activity event with `source=macos` does not prove extension
traffic and cannot be copied into `extension_profiles`. Production extension
evidence must show `source=extension` in Admin Activity and the
`chrome_extension` traffic surface for each of the two extension devices.

The production payload uses these exact nested record shapes:

- managed rule cases carry the existing rule/action/request/Activity fields
  plus `positive_input_sha256`, `near_miss_input_sha256`,
  `activity_source=macos`, the exact desktop-device SHA-256, and the initial
  signed policy/bundle pair;
- custom rule cases additionally carry `behavior_taxonomy`, hashed lineage and
  canonical descriptor, integer version/priority, override flag,
  condition/exception facets, positive/control input hashes, and canonical
  match-count/order hashes, with the same exact macOS source/device/signed-pair
  binding;
- each application case carries one listed and one unlisted application hash,
  two request IDs, both observed results/upstream-hit counts, both local/admin
  Activity results, an integer policy revision, `activity_source=macos`, the
  exact desktop-device SHA-256, and a distinct observed signed policy/bundle
  pair for that mode;
- each routing case carries primary/control probe kinds and destination hashes,
  two request IDs, both observed routes/upstream/Activity results, execution
  scope, native-routing state, and the active signed exclusion-set SHA-256 and
  actual count, plus the same exact macOS source/device binding and a distinct
  observed signed policy/bundle pair for that mode; and
- every lifecycle action carries the exact admin API/history correlation UUID,
  transition/state, tenant SHA-256, stable pseudonymous admin-actor subject
  SHA-256, one hashed lineage, integer rule version and policy revision,
  canonical descriptor SHA-256, and `verified=true`. It also carries a separate
  unique client-observation UUID, source
  `signed_client_bundle_after_admin_policy_history`, and the distinct signed
  policy/bundle pair actually fetched after the history event. Admin lifecycle
  history is not device Activity and must not be assigned a fabricated device;
  and
- `extension_profiles` carries exactly two ordered one-way profile/device
  identities, normal `macos-ui` installation and restart evidence, five exact
  signed policy/bundle identities, 121 profile-bound rule receipts, and nine
  application/rule-control phase receipts per profile. Every receipt binds its
  taxonomy, reviewed input/rule, observed action, exact policy/bundle identity
  for its phase, unique evidence IDs, and Activity/usage/sensor observations
  to `traffic_surface=chrome_extension` and
  `admin_activity_source=extension`.

Use the schema's deterministic privacy-safe export IDs for extension install,
restart, receipt, and sensor records (`ext-pN-*`) and retain the QA authority's
controlled mapping to the raw observations. Allowed usage receipts keep the
exact canonical production Activity request UUID. This keeps the gzip/base64
secret within its bound without weakening cross-profile or desktop-ID checks.

`custom_input_hash_contract` must be exactly `sha256_utf8_nfc_v1`. No nested
record accepts a raw prompt, rule condition, application ID, or destination.
The aggregator independently recomputes:

- the candidate package filename, SHA-256, source, version, and build in every
  layer;
- the reviewed source corpus SHA-256 and the exact UTF-8 positive/near-miss
  hash pair for each of all 51 managed rules;
- the exact seven-class custom taxonomy, action distribution, priorities,
  override/order behavior, condition/exception facets, positive/control
  pairs, canonical descriptors, and custom rule-corpus SHA-256;
- unique rule, case, browser, request, custom-lifecycle action, and signed-bundle
  observation IDs;
- Safari plus two isolated Chrome browser identities and their Activity IDs;
- two distinct hashed extension profiles and extension devices, with no
  extension evidence-ID reuse across profiles or with desktop request IDs;
- the exact 121-receipt taxonomy per extension profile (51 managed positives,
  51 managed near-misses, seven custom positives, seven custom near-misses,
  three facet controls, exception bypass, and baseline), plus the fixed nine
  phase receipts; the derived totals are 242 main cases, 18 phase cases, 170
  extension usage events, and 384 sensor events;
- the non-self-declared listed/unlisted outcomes for all three application
  modes and AI/non-AI or exclusion/near-miss routes for all three routing
  modes; and
- one custom-rule lineage through Create/Draft, Submit/Pending approval,
  Approve/Active, Edit replacement/Active v2, Disable, and Archive, with
  strictly increasing policy revisions and a changed versioned descriptor.

Prior-upgrade attestation, manifest, and lifecycle contracts are respectively
`macos_true_prior_version_upgrade_v2`, `macos_prior_upgrade_manifest_v2`, and
`macos_prior_upgrade_lifecycle_v2`. All three carry
`previous_package_size` and an exactly matching
`prior_release_bootstrap` value. The normal value is `null`, and the payload
records the lower notarized `.pkg` identity, the
candidate download SHA-256, schema-v4 update discovery, exact ordered lifecycle
steps, one unique macOS Activity request, and before/after one-way hashes for
tenant, device, normalized configuration, CA, and policy cache. Those hashes
must be identical across the upgrade. The signed attestation and manifest must
agree with the recomputed step and request counts.

The one reviewed exception is candidate `1.0.224` upgrading from the official
raw `v1.0.223` asset. For that case only, pass
`--prior-release-bootstrap deployments/macos/prior-release-bootstrap.json` to
the aggregator and repeat that exact reviewed object in all three signed prior
records. It pins repository/tag/commit, raw filename/SHA-256/byte size,
`arm64`+`x86_64`, absent codesigning, rejected Gatekeeper state, and
`unsigned_raw_binary` trust. Omitting or changing the config, changing any
prior field, or using it for `1.0.225` or later is rejected. Later upgrades
return to the lower Developer ID/notarized `.pkg` path with a null bootstrap.

The separately signed lab payload must contain one case for every required
entry in `deployments/macos/macos-support-matrix.json`. Each case repeats exact
candidate identity and records native `uname` and process architecture with
`sysctl_translated=false`, `sw_vers` major/full/build, account class, one-way
host identity, Chrome/Safari versions, unique traffic IDs, PAC service count,
and install/launch/login-Keychain trust/PAC/browser traffic/Activity results.
It also records unique witnessed action IDs for LaunchAgent restart,
logout/login, reboot, abnormal crash recovery, active uninstaller execution,
cleanup, and native `ai_only` plus `all` activation. Those two native broad-mode
activations are valid only when the same case proves a disposable, isolated lab
host and `corporate_managed_host=false`.

A standard-user case cannot use a generic authorization boolean. It must carry
an approved method (`approved_mdm_profile`,
`interactive_user_and_admin_authorization`, or
`approved_privileged_management`), one-way hashes of the approval reference and
sanitized observed authorization evidence, distinct one-way identities for the
standard user and privilege authority, and explicit authorization results for
package installation and login-Keychain trust. It must also set
`routing_broker_owner_authorized=true` only after proving that the
package-installed root broker authenticated the recorded installation-owner
UID and `GeneratedUID` and committed PAC mutation through the native
SystemConfiguration transaction.
It must also record separate unique action IDs and sanitized evidence hashes
for native PAC activation and native PAC removal, with both operations observed
successfully from the standard-user case. These are independently signed lab
observations, not checkboxes an evidence producer may infer from an approval.
If the product has no real supported authorization path, keep that matrix cell
and the release blocked; do not construct an attestation. Lab attestation,
manifest, and cases use the `macos_native_lab_matrix_v2`,
`macos_native_lab_matrix_manifest_v2`, and
`macos_native_lab_matrix_cases_v2` contracts.

`manifest.json` is limited to 16 KiB, production `cases.json` to 256 KiB,
`desktop-activity-import.json` to 16 KiB, the extension import receipt to
32 KiB, `routing-watchdog-summary.json` to 16 KiB, lab-matrix `cases.json` to
64 KiB, and `lifecycle.json` to 16 KiB. The schemas reject unknown or duplicate fields,
non-finite values, symlinks, missing or extra files, and duplicate IDs. The
payloads intentionally have no field for credentials, tenant/device plaintext,
prompt/response content, host/path content, client configuration, browser
state, or CA private material. Hash identities before export and use only
synthetic bounded case/rule labels. The complete field contracts live beside
`PRODUCTION_FIELDS`, `PRIOR_UPGRADE_FIELDS`, and `LAB_MATRIX_FIELDS` in
`deployments/macos/aggregate-qualification.py`.

The Application and Installer certificates are separate identities. A release
is blocked if any credential is absent, signing identity differs from the
approved team, notarization is not accepted, stapling fails, Gatekeeper rejects
the package, or the exact-package native journey fails. Never set manifest
assurance fields to `passed` based only on a build or signature check.

Verify the candidate before installation:

```sh
shasum -a 256 wcf-client-macos-universal.pkg
pkgutil --check-signature wcf-client-macos-universal.pkg
spctl --assess --type install --verbose=4 wcf-client-macos-universal.pkg
xcrun stapler validate wcf-client-macos-universal.pkg
```

After expanding a disposable copy of the package, verify the installed binary
with `codesign --verify --strict --verbose=4`, `lipo -archs`, and
`xcrun vtool -show-build`. Keep expansion output outside the evidence bundle if
it contains a full signed executable; record hashes and command results instead.

### Gate ownership

| Gate | Execution | What it can prove |
|---|---|---|
| Go/unit/contract suite | Automated CI on macOS | Deterministic service, routing, trust, policy, package, and metadata logic |
| Disposable mock-gateway product journey | Native harness in an active GUI login session, automated around any witnessed current-user authentication, with explicit destructive-test opt-in | Exact package behavior and cleanup on that host, without production dependence |
| Apple signing/notarization | Automated only for an authorized tag | Identity, hardened-runtime signature, notarization, staple, and Gatekeeper acceptance |
| Supported OS/CPU matrix | Managed Mac lab; automated where runners exist, otherwise witnessed manual runs | Compatibility beyond the single CI runner |
| Production portal and enrollment | Approved QA operator, optionally driven by credential-safe headless browser automation | Real account/tenant, admin policy publication, enrollment, Activity, and restoration |
| Release publication | Separate protected manual invocation after candidate and QA phases | Manifest and published bytes correspond to the already qualified prior-run artifact |

A result from one row never implies another row passed. In particular, mock
Activity is not production Activity, a notarized package is not a functional
package, and browser automation does not waive production change approval or
evidence review.

Per-user trust settings can still require the logged-in user to authenticate
and can block a noninteractive process. A stock headless or unattended CI
runner does not qualify the real login-Keychain trust and Chrome journey unless
that authentication path is explicitly provisioned, exercised, and recorded.
Until such a runner is proven, treat that portion of the exact-package journey
as a witnessed native release gate; do not bypass it or substitute System
Keychain trust.

## Required platform coverage

The checked-in support contract explicitly claims macOS 12, 13, 14, 15, and
26. For the current universal package, every cell below is required:

| macOS major | Native Intel `x86_64` | Native Apple silicon `arm64` |
|---|---|---|
| 12 | administrator + standard user | administrator + standard user |
| 13 | administrator + standard user | administrator + standard user |
| 14 | administrator + standard user | administrator + standard user |
| 15 | administrator + standard user | administrator + standard user |
| 26 | administrator + standard user | administrator + standard user |

That is 20 mandatory cases in
`deployments/macos/macos-support-matrix.json`. A release remains blocked until
all 20 exist for the exact candidate. Lack of lab hardware is not a waiver. The
schema can classify a combination as unavailable only when the product no
longer claims it or the vendor does not support that architecture, with a
review-reference SHA-256; the support matrix and user-facing support contract
must change together in a reviewed candidate commit. An unavailable entry is
explicitly not a support claim and cannot be counted as tested coverage.

Record the exact `sw_vers` and `uname -m` output for each host. Rosetta execution
is additive and must be labeled `translated`; it does not satisfy native Intel
coverage. A single `macos-latest` CI runner does not prove the full support
matrix.

Every required case includes native install, launch, login-Keychain trust,
system PAC, Chrome and Safari traffic, LaunchAgent restart, witnessed
logout/login and reboot, abnormal crash recovery, active uninstaller cleanup,
and native `ai_only`/`all` activation on a disposable isolated lab network.

Also exercise two account types on disposable machines:

- an administrator desktop user; and
- a standard desktop user after an administrator installs the package. If that
  deployment workflow uses the package-installed routing broker, test the exact
  recorded-owner socket authentication and native SystemConfiguration
  activation/removal path.

Login-Keychain trust is a per-user operation and must not fall back to the
System Keychain. The enrolled user does not receive a separate
`networksetup` authorization grant: the root broker performs the bounded PAC
transaction after authenticating the installation owner. If that owner check,
the SystemConfiguration transaction, or mutation of the current default login
Keychain fails, record the exact supported MDM/admin workflow or keep that
deployment class blocked. Do not silently narrow the support claim after
release.

## Test-host preflight

Use a disposable or revertible Mac. The full journey intentionally changes
network routing and Keychain trust.

- [ ] FileVault or equivalent test-lab disk protection is enabled.
- [ ] The user is non-root, owns a real home directory, and has a GUI launchd
  domain.
- [ ] The current default login Keychain is unlocked or an operator is present
  to complete current-user authentication if macOS requests it.
- [ ] `sudo -n true` succeeds for automated native runs, or a human is assigned
  to enter credentials for the explicitly documented package or native-routing
  steps. Login-Keychain trust is not a System/admin-domain mutation.
- [ ] Ports 8400 and 8401 are unused.
- [ ] No WCF process, package receipt, installed binary, symlink, LaunchAgent,
  `~/.wcf` enrollment, WCF PAC, WCF launchd variables, or WCF CA exists.
- [ ] Chrome and Safari are installed. Create two new, isolated Chrome profiles;
  do not reuse a personal profile.
- [ ] The controlled upstream and production gateway are reachable directly.

Snapshot every enabled network service before mutation:

- automatic proxy URL and enablement;
- HTTP, HTTPS, and SOCKS manual proxy state;
- bypass-domain state if managed outside WCF;
- the presence and hash of every launchd proxy/CA environment value WCF
  inspects; and
- relevant System and login Keychain certificate fingerprints and trust state.

Do not store a raw foreign proxy URL, username, password, PAC body, or CA export
in evidence. Record presence, ownership classification, and a one-way hash when
comparison is necessary. The cleanup gate compares the final snapshot to this
baseline.

## Automated and mock-gateway gates

Run these before any production mutation:

- [ ] Full repository tests required by the branch pass.
- [ ] `go test -race -count=1 -timeout 10m ./cmd/wcf-client` passes natively on
  macOS.
- [ ] Focused LaunchAgent tests prove private atomic plist creation, no runtime
  secrets in `ProgramArguments`, RunAtLoad bootstrap readiness without a
  destructive startup restart, modern bootout behavior, background UI
  suppression, ownership refusal, rollback, and idempotent remove.
- [ ] Focused routing tests cover every enabled service, exact PAC ownership,
  HTTP/HTTPS/SOCKS foreign preflight, all inspected launchd variables,
  postcondition verification, reverse-order rollback, cleanup error reporting,
  and preservation of changed/foreign state.
- [ ] Focused trust tests prove new trust is installed only in the resolved
  default login Keychain; System and login preflight inspection; refusal of an
  unowned preexisting exact certificate in either Keychain; real trust
  evaluation rather than presence alone; durable pending and active ownership;
  prompt cancellation; ambiguous command results; timeout/output bounds; exact
  trusted-cert removal; legacy System ownership cleanup; and interrupted
  cleanup recovery.
- [ ] Package contract tests prove two slices, macOS 12.0 minimum, expected
  version, stable paths, permissions, signature mode, receipt, a protected
  version-bound end-user uninstall entry point, and a post-install
  user-context migration/restart only for an already loaded exact current or
  legacy WCF LaunchAgent. Fresh installs and foreign/ambiguous services must
  receive no user-state mutation.
- [ ] Finder/Spotlight launcher tests prove an exact signed app bundle, fixed
  protected executable, empty child argument vector, unsafe-environment
  scrubbing, universal slices, macOS 12.0 minimum, generic native failure UI,
  and refusal of symlinked, writable, hard-linked, non-Mach-O, or
  mixed-generation targets.
- [ ] Download/update contract tests prove schema-v4 `.pkg` selection, immutable
  URL construction, manifest membership, bounded schema-v3 raw fallback, and
  exact extension assurance SHA-256 binding.

Run the exact package through the disposable native harness referenced by the
release workflow (`scripts/qa/macos-client-smoke.sh`). The release is blocked if
that harness is missing, non-executable, skips because the host is not clean,
or does not emit a successful redacted `result.json`. The harness must install
the package rather than execute a build-tree binary, and it must finish by
exercising the package-installed
`/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall`
command.
It first requires a clean worktree at the exact candidate commit, creates a Git
archive of that commit, and extracts it as a root-owned, read-only
`/private/var/tmp/wcf-macos-smoke.*/source` tree. It removes extended ACLs and
rejects any that remain; binds the archive digest, complete inventory, source
device/inode, and commit; and builds the gateway from that tree with exact
`GOTOOLCHAIN=go1.25.12`. It publishes the package, root-built gateway, extension,
hosts helper, controlled upstream, routing watchdog, and complete executed
helper map—including indirect `scripts/qa/linux-extension-cdp.py`—to an
identity-bound root stage, re-hashes them after publication, and uses only those
paths at privileged boundaries. Source identity and hashes are bookended after
execution. Each package install rechecks staged mode and hash; any source
mutation, identity/inventory mismatch, or extended ACL fails closed and disables
destructive cleanup rather than deleting an ambiguous root path.

The harness always exercises native curl and two isolated Chrome profiles. On a
disposable Mac with an active GUI login session, set
`WCF_MACOS_SAFARI_WEBDRIVER=1` to add the bounded shipping-Safari phase in
`scripts/qa/macos-safari-webdriver.py`. The helper uses `/usr/bin/safaridriver`
and the W3C protocol directly; it never runs `safaridriver --enable`, changes a
Safari preference, accepts an insecure certificate, or substitutes a bundled
WebKit browser. An operator must enable Remote Automation once on the
disposable host through the witnessed Apple workflow before the test starts.

The same native run must first prove there is no MDM/DEP enrollment or installed
WCF configuration profile that could refresh its identity-bound fixture. Through
the package-installed LaunchAgent and authenticated root broker it rejects
mode-`0644`, mode-`0666`, signed-in-user-writable extended-ACL, Tenant URL-only,
App ID-only, malformed, unknown-key, and type-confused domains atomically with
generic, value-free warnings. Safe native phases cover an UpdateCheck-only
profile, explicit guest/self-serve preservation, XML and binary full tuples,
matching partial-target completion, foreign partial-target non-mixing, complete
and partial credential-bound identity preservation, boolean `false` and integer
`0` opt-outs, and boolean `true`/integer `1` both permitting checks normally and
preserving a separately tracked launchd opt-out. It then restarts the exact
LaunchAgent and requires an exact new per-run opt-out event. Before and after each
identity-bound fixture removal, the harness proves routing, both Keychains, and
broker recovery state are unchanged. Fail-closed scans cover install and remove
stdout/stderr, the root and LaunchAgent logs, process command, LaunchAgent plist
and launchd state, dashboard status, and all hidden or ignored retained evidence.
Process, launchd, logs, and retained evidence contain none of the synthetic
values. Status deliberately retains its product Tenant URL and email fields but
must omit every App ID, credential token, tenant ID, and managed path.

It also receives the exact candidate `wcf-sensor-chrome.zip`. In two additional
isolated Google Chrome profiles it enables Developer mode, bootstraps the exact
unpacked package through the profile-scoped DevTools endpoint, and clicks that
extension’s normal **Reload** button. It requires the unload/load lifecycle and
exact enabled path, ID, and version. Both profiles then restart without the
bootstrap flag, extension-loading flags, or another installation call.
The required combined result is 242 policy cases, 170 extension usage events,
384 sensor events, two distinct extension device identities, signed refresh
and evidence proof, clean restart, cleanup, and retained-evidence sanitization.

The Safari phase must emit `safari-attestation.json` for the same package SHA,
source commit, version, and build. It proves the shipping Safari process, exact
enabled PAC, default login-Keychain CA and System-Keychain absence, strict HTTPS
rendering, one upstream hit, and matching local/gateway Activity before closing
the WebDriver session. The native `result.json` deliberately continues to state
`safari_verified=false` and `full_parity_qualified=false`; only the independent
Safari attestation can satisfy that component gate.

The mock-gateway journey must prove all of the following:

- [ ] install and version/build binding;
- [ ] exact `/Applications/WebCook Firewall.app` receipt, ownership, signature,
  bundle hashes, real LaunchServices open, authenticated dashboard handoff, no
  duplicate client, and unchanged enrollment/routing state;
- [ ] enrollment and refresh-token rotation;
- [ ] signed schema-v2 policy and JWKS validation;
- [ ] local CA trust and PAC readiness on every enabled service;
- [ ] HTTP, HTTPS, WebSocket, and secure WebSocket coverage where the fixture
  supports them;
- [ ] CLI, Safari, and two fresh Chrome-profile traffic paths;
- [ ] all application modes and all three macOS traffic modes;
- [ ] every signed managed rule and the complete custom-rule fixture;
- [ ] the same complete rule/application matrix through the exact release
  extension in two real Google Chrome profiles, with exact browser-extension
  Activity receipts and restart restoration;
- [ ] local Recent Activity and exact gateway Activity receipt;
- [ ] launchd restart, user login simulation, offline authenticated
  last-known-good restoration, and invalid-bundle rejection;
- [ ] same-device package upgrade; and
- [ ] exact security cleanup, package removal, and restoration of the preflight
  snapshot.

The WS/WSS protocol gate must exchange an actual masked client frame and exact
server echo, not stop at a 101 handshake. For an enrolled in-scope connection,
also retain evidence that extension offers were removed and an extension-
negotiating or otherwise invalid upstream 101 produced 502 rather than reaching
the browser. Run managed, custom block, custom monitor, DLP, application,
provider/model, and quota cases as post-upgrade messages and correlate each
message-level local and gateway Activity record to its signed policy tuple.
Repeat one rule after refreshing policy on the still-open connection.

Fragment a blocking marker across frames and interleave a ping: the ping may
reach upstream, but no data fragment may do so. Exercise unmasked, RSV,
reserved-opcode, fragmented/oversized-control, invalid UTF-8/close, non-minimal
length, more-than-4-MiB, and more-than-1,024-fragment negatives and verify close
1002/1009. A policy denial must close 1008. For realtime paths, cover allowed,
denied, and undetermined models selected through the bounded `model` query and
a recognized `session.update`; confirm unrelated query values are absent from
Activity. A denied or malformed explicit query model must return a local
403/400 before upstream dispatch, while an absent model is deferred to the first
inspected generation message. Confirm server frames are structurally validated
and bounded; server-to-client payload content remains outside policy
inspection. WS/WSS is not qualified by an echo alone.

An ad-hoc package may be used to debug the harness on a local Mac. Its results
must be labeled `local_adhoc` and cannot satisfy signing, notarization,
Gatekeeper, production, or public-release gates.

## Native install and enrollment procedure

1. Obtain the exact package from the approved immutable candidate channel. As a
   user-facing download check, use the production portal's macOS download when
   that channel exposes this candidate, then compare its digest byte-for-byte
   with the recorded candidate. A currently published older package does not
   qualify a newer candidate. Never publish an unqualified candidate merely to
   make this step possible.
2. Record `stat -f '%u:%g:%Lp' /Applications`; accept only `0:80:775`
   (`root:admin 0775`) or `0:0:755` (`root:wheel 0755`). Install the exact
   package:

   ```sh
   sudo /usr/sbin/installer \
     -pkg ./wcf-client-macos-universal.pkg \
     -target /
   ```

3. Verify the receipt, root-owned stable executable, non-writable permissions,
   symlink target, version, binary hash, code signature, and both slices. Also
   verify `/Applications` still has the exact metadata recorded in step 2,
   while the package BOM declares the canonical `root:admin 0775` parent. The complete
   `/Applications/WebCook Firewall.app` is `root:wheel`, signed by the same
   approved Developer ID Application team, and its executable is exactly
   `arm64` plus `x86_64` with a macOS 12.0 minimum.
4. Start `/Library/Application Support/WebCook/WCF Client/bin/wcf-client` as
   the non-root test user. Confirm the
   setup page is served only on loopback.
5. In the production admin portal, open **Devices** for the dedicated QA tenant
   and copy the Tenant URL and App ID. Keep the App ID masked except for the
   brief copy action.
6. In the local loopback dashboard, choose **Join Organization**, paste the two
   values, select **Connect**, and complete any sign-in step. Do not use CLI
   enrollment and do not capture the App ID.
7. Verify a single new device appears under **Devices** with the expected
   hostname, OS, OS version, client version, QA identity, and assigned role.
   Record the device ID only after checking it matches local state.
8. Wait for nonempty policy and bundle versions and `policy_sync_ready=true`.
   Verify that the signed policy identity matches the admin portal revision.
9. While that enrolled client remains running, open **Bypass Gateway Client** from
   Finder or Spotlight. Confirm the existing authenticated loopback dashboard
   is shown, the original client remains alive, no second client remains, and
   enrollment, native routing, Keychain trust, and launchd environment are
   unchanged. Do not supply or record a production Tenant URL or App ID as app
   arguments.
10. Run `"/Library/Application Support/WebCook/WCF Client/bin/wcf-client" --install`
    as the same user. Inspect the plist
   and `launchctl print gui/<uid>/ai.webcook.wcf-client`; prove the plist contains
   no Tenant URL, App ID, token, mode, proxy address, or dashboard address.
11. Close the interactive browser and client as directed by the harness, let the
   LaunchAgent own the runtime, and prove it does not open a browser on start or
   restart.

Enrollment is failed if the portal creates duplicate devices after a single
retry, the device belongs to another tenant, the App ID appears in process
arguments/plist/log/evidence, or local state commits after the gateway rejects
the request.

## CA trust and PAC procedure

From the local dashboard select **Enable system proxy**. Unlock or confirm the
current default login Keychain and authenticate as the logged-in user if macOS
requests it. The package-installed root broker must authenticate the recorded
installation owner and commit the native SystemConfiguration PAC transaction;
the enrolled user must not need a separate `networksetup` authorization. A new
installation must not request administrator authorization to mutate the System
Keychain.

- [ ] The private durable ownership record has schema 1, phase `active`, store
  `login`, and the exact path returned by `security default-keychain -d user`.
- [ ] The exact WCF CA is present in that Keychain, is absent from the System
  Keychain, and native `security verify-cert` accepts it using the recorded
  Keychain.
- [ ] A certificate with the same subject but another fingerprint is not
  treated as owned.
- [ ] Every enabled network service has the exact
  `http://127.0.0.1:8401/proxy.pac` URL enabled.
- [ ] HTTP and HTTPS manual proxies are disabled only when they are a legacy
  exact WCF loopback value; SOCKS is never adopted as WCF state.
- [ ] `HTTP_PROXY`, `HTTPS_PROXY`, and `NODE_EXTRA_CA_CERTS` are exact for newly
  launched processes.
- [ ] `REQUESTS_CA_BUNDLE` and `SSL_CERT_FILE` do not point at the WCF root
  alone, and unrelated CA variables remain untouched.
- [ ] Local status reports `routing_state=ready`, `tls_trusted=true`, and
  `enforcement_ready=true` together.
- [ ] Chrome, Safari, Node, Python `urllib`, and Apple `/usr/bin/curl` still
  trust a normal public HTTPS control site as well as the controlled
  intercepted endpoint through their documented routing path.
- [ ] Do not use generic Python Requests as native-Keychain evidence. A
  certifi/private-bundle runtime qualifies only through an explicitly scoped
  per-runtime test that copies its exact base bundle, appends the WCF CA to a
  separate private file, preserves any private roots, and exports
  `REQUESTS_CA_BUNDLE` only to that child process. The client must not publish
  that override globally or replace a foreign CA variable.
- [ ] Leave a login-Keychain add/remove confirmation pending for more than 15
  seconds, then approve it before the five-minute mutation deadline. The
  operation must complete and verify exact trust without entering cleanup
  state. Also test explicit cancel and an injected ambiguous five-minute
  timeout; cancel leaves no residue, while ambiguity retains retry evidence.

Restart browsers and terminal applications after routing/trust changes before
judging them. A browser-only success is not proof that launchd-routed native
applications work, and a curl command with explicit `--proxy` is not proof that
the PAC works.

### Foreign-state negative matrix

On a disposable restored snapshot, introduce one foreign layer at a time:

1. an enabled foreign PAC;
2. an enabled HTTP manual proxy;
3. an enabled HTTPS manual proxy;
4. an enabled SOCKS proxy;
5. each upper- and lower-case HTTP(S)/ALL proxy launchd variable;
6. `NO_PROXY`/`no_proxy`; and
7. each inspected foreign CA environment override.

For every case, **Enable system proxy** must fail before the first WCF mutation,
the foreign value must be byte-for-byte unchanged, logs must not reveal its
URL/value, and `enforcement_ready` must remain false. Also replace a WCF-owned
value after successful setup and prove Disable/uninstall does not erase the
replacement. Restore the disposable host between cases; never perform this
matrix on a corporate-managed workstation.

## Traffic-routing matrix

Drive policy changes from **Device configuration → Traffic routing → macOS**.
For each publication, wait for a new signed policy/bundle identity on the
client before sending probes.

On an operator or production-enrollment machine, exercise `ai_only` and `all`
through isolated PAC evaluation while native system routing remains disabled.
The two macOS role/routing phases allow 360 seconds for policy convergence:
15 seconds for polling, four 75-second routing lifecycle operations, a
10-second postcondition check, and 35 seconds for native environment/IPC work.
This observation budget does not change operator-safety, enrollment, or cleanup
deadlines. The shared Linux phase default remains 35 seconds.

Only signed `all_plus_exclusions` with a reviewed, non-empty active exclusion
set may be activated natively in that journey. Record the exact active signed
set's canonical SHA-256 and actual count; do not substitute a hardcoded vendor
or recovery-host list. Native activation of `ai_only` and `all` belongs
exclusively to the separately signed lab-matrix cases, on disposable hosts
attached to an isolated lab network. A PAC string assertion does not satisfy
that native lab gate.

### Production operator-access watchdog

Run the production watchdog around the native `all_plus_exclusions` interval.
It is not a production traffic generator and accepts no tenant credential or
gateway control URL. First confirm that the reserved LaunchAgent's printed
`path` and `program` are the current user's owned plist and the protected
package executable, then boot it out while retaining the plist. Start that
same protected executable in the foreground and retain its shell PID. Do not
use `pgrep`, a name match, the product command symlink, or an already-running
LaunchAgent PID as the foreground identity.

```sh
WCF_CLIENT='/Library/Application Support/WebCook/WCF Client/wcf-client'
WCF_UID="$(id -u)"
launchctl print "gui/$WCF_UID/ai.webcook.wcf-client"
# Stop here unless the printed path and program are exactly the expected WCF values.
launchctl bootout "gui/$WCF_UID/ai.webcook.wcf-client"
"$WCF_CLIENT" &
WCF_CLIENT_PID=$!
WCF_VERSION="$("$WCF_CLIENT" --version | sed -n 's/^wcf-client //p')"
```

The following is the exact invocation shape; replace only the checkout path,
Node path, and private output directory. The output paths must not already
exist. Keep the parent shell alive:

```sh
WCF_REPO=/absolute/path/to/the/exact-candidate-checkout
WCF_CLIENT='/Library/Application Support/WebCook/WCF Client/wcf-client'
WCF_WATCHDOG_DIR=/absolute/private/path/watchdog-run
WCF_NODE=/opt/homebrew/bin/node

umask 077
mkdir "$WCF_WATCHDOG_DIR"
"$WCF_REPO/scripts/qa/macos-routing-watchdog.py" \
  --mode production \
  --parent-pid "$$" \
  --dashboard-url http://127.0.0.1:8401 \
  --pac-url http://127.0.0.1:8401/proxy.pac \
  --proxy-url http://127.0.0.1:8400 \
  --node-ca-path "$HOME/.wcf/ca/wfca.crt" \
  --event-log "$WCF_WATCHDOG_DIR/events.jsonl" \
  --ready-file "$WCF_WATCHDOG_DIR/ready" \
  --finish-file "$WCF_WATCHDOG_DIR/finish" \
  --timeout-seconds 20 \
  --poll-seconds 1 \
  --cleanup-dwell-seconds 3 \
  --client-stop-seconds 10 \
  --client-kind foreground \
  --client-pid "$WCF_CLIENT_PID" \
  --client-executable "$WCF_CLIENT" \
  --expected-client-version "$WCF_VERSION" \
  --launch-agent-plist "$HOME/Library/LaunchAgents/ai.webcook.wcf-client.plist" \
  --networksetup /usr/sbin/networksetup \
  --launchctl /bin/launchctl \
  --sudo /usr/bin/sudo \
  --node "$WCF_NODE" \
  --ps /bin/ps \
  --lsof /usr/sbin/lsof \
  --proxy-env-probe "$WCF_REPO/scripts/qa/macos-proxy-env-probe.py" \
  --proxy-env-probe-url https://openai.com/ \
  --proxy-env-probe-url https://api.openai.com/v1/models \
  --proxy-env-probe-url https://chatgpt.com/ \
  --proxy-env-probe-url https://cdn.chatgpt.com/ \
  --proxy-env-probe-url https://oaistatic.com/ \
  --proxy-env-probe-url https://cdn.oaistatic.com/ \
  --proxy-env-probe-url https://oaiusercontent.com/ \
  --proxy-env-probe-url https://files.oaiusercontent.com/ &
WCF_WATCHDOG_PID=$!
```

Enable only the reviewed signed `all_plus_exclusions` policy and wait for the
mode-0600 `ready` file before continuing production Activity checks. To finish,
create the exact owner-only signal and wait; finish deliberately quiesces the
foreground client and clears routing rather than restoring or changing policy:

```sh
/usr/bin/python3 - "$WCF_WATCHDOG_DIR/finish" <<'PY'
import os
import sys

flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
descriptor = os.open(sys.argv[1], flags, 0o600)
with os.fdopen(descriptor, "wb") as stream:
    stream.write(b"finish\n")
PY
wait "$WCF_WATCHDOG_PID"
"$WCF_REPO/scripts/qa/verify-macos-routing-watchdog.py" \
  --mode production \
  --event-log "$WCF_WATCHDOG_DIR/events.jsonl" \
  --summary "$WCF_WATCHDOG_DIR/summary.json" \
  --max-unsafe-seconds 20
```

The v1 production evidence proves an eight-host logical PAC/`NO_PROXY` oracle:
`openai.com`, `api.openai.com`, `chatgpt.com`, `cdn.chatgpt.com`,
`oaistatic.com`, `cdn.oaistatic.com`, `oaiusercontent.com`, and
`files.oaiusercontent.com` must be `DIRECT`; `not<family>` and
`<family>.invalid` for each of the four families must remain the exact WCF
`PROXY`. Six currently DNS-routable endpoints provide credential-free `HEAD`
response evidence. `cdn.chatgpt.com` and apex `oaiusercontent.com` are currently
NXDOMAIN and therefore prove only logical bypass classification. The sanitized
summary reports `logical_direct_probe_count=8`,
`live_https_response_count=6`, and `boundary_probe_count=8`; it must never claim
eight public responses. It also fixes `traffic_mode=all_plus_exclusions` so the
evidence cannot be presented as qualification for either broader native mode.
It also fixes `tooling_contract=macos_production_canonical_tools_v1`.
Production-path unit fixtures that use mock system tools are emitted only as
`macos_watchdog_test_tools_unqualified_v1`; the release aggregator rejects
that contract even if its outer digest is otherwise valid.

The watchdog also proves exact uppercase launchd proxy values, empty conflicting
lowercase/`ALL_PROXY` values, and no new matching record in local WCF Activity.
It binds the foreground PID's UID, start identity, protected executable, exact
dashboard listener, CSRF health version, and the user-owned mode-0600 WCF plist.
The verifier records `authenticated_finish_verified=true` only after the
dashboard-authenticated shutdown and full cleanup sequence succeeds. It also
records the SHA-256 of the exact mode-0600 private event log as
`event_log_sha256`; retain that JSONL outside the sanitized evidence directory
so an independent reviewer can match it to the signed production result.
On unsafe PAC, bounded unavailability, parent loss, or finish it first shuts
down that exact client, then removes only the still-exact WCF PAC and launchd
values. Two consecutive cleanup dwell windows catch delayed reacquisition. An
exact matching LaunchAgent that appears mid-run is booted out and the run fails
closed. A foreign or ambiguous reserved service is never touched; the separately
bound foreground client is still quiesced, exact routing is cleared, and the
run cannot produce release evidence. Production mode never calls deterministic `/control`
endpoints. Recheck normal OpenAI/ChatGPT access after the watchdog completes;
restart the client only after confirming routing remains disabled.

| Mode | Positive checks | Negative controls |
|---|---|---|
| AI traffic only | Known AI API/browser destinations return `PROXY 127.0.0.1:8400`; controlled AI requests appear locally and in admin Activity | Unrelated HTTP(S) site returns `DIRECT` and produces no client Activity |
| All traffic | Controlled AI and non-AI HTTP(S) destinations are proxied; gateway/local/update recovery destinations remain direct | No arbitrary public host is silently direct |
| All traffic + exclusions | Native host exclusions return `DIRECT` and produce no inspected request; a separate full-URL PAC interpreter checks host, path, contains, and regex rules | Native host near misses remain proxied; interpreter checks cover adjacent paths, query-only path strings, contains near misses, and regex near misses |

Then replace the full exclusion list and remove it. The old exclusions must stop
matching, the new list must be signed and active, and an empty list must return
to full coverage. Prove native host addition, withdrawal of the old host, and
removal of the replacement host with paths that cannot match a path exclusion.
Record native routing and full-URL interpreter evidence separately. CFNetwork
on macOS 15.2 sanitizes both HTTP and HTTPS PAC inputs to the origin; it cannot
exercise path-based bypass even when a direct JavaScript evaluation succeeds.
Do not infer native policy refresh from the dashboard or freshly fetched PAC
alone: the OS can retain a cached script after its contents change at the same
URL. The native probes must demonstrate that routing follows the new policy.

Test trailing-dot and mixed-case hosts. Test malformed and
unsupported regex publication rejection; it must never replace the active
last-known-good bundle.

## Application-policy matrix

Use one controlled application with primary, alias, and bounded dependency
domains. Record the policy revision and client bundle for every phase.

- [ ] **Monitor-only:** listed and unlisted requests reach the controlled
  upstream and Activity records application disposition `monitor`.
- [ ] **Denylist:** an explicitly blocked primary/alias request returns the
  expected block before upstream; an unlisted request is allowed. Dependencies
  are not accidentally converted into blocked application identities.
- [ ] **Allowlist:** explicitly allowed primary/alias traffic and only its
  declared dependency capabilities pass; an unlisted primary, direct
  dependency navigation, unrelated initiator, and undeclared resource type are
  blocked before upstream.
- [ ] Switching modes creates a new immutable policy version and the client
  never reports an optimistic or mixed revision.

Repeat representative browser probes in Safari and both isolated Chrome
profiles, then repeat after browser restart. The desktop package test is
separate from the Chrome extension test: do not attribute extension Activity
or policy behavior to the macOS client.

For the extension gate, spot checks are also insufficient. Each of the two
isolated extension profiles must run the same 121-case oracle: 51 managed
positives, 51 managed near-misses, seven custom positives, seven custom
controls, and the required application, exception, and priority facets. The
combined evidence must reconcile exactly 170 allowed usage receipts and 384
sensor events with the two enrolled extension devices. Filter admin Activity
by **Browser extension** and the matching profile device; a desktop `source`
of `macos` cannot satisfy this gate.

## Every-rule and custom-rule matrix

Spot checks are insufficient. Enumerate the managed rules in the exact signed
bundle and run one unique positive corpus case plus a near-miss control for
each. The current starter pack contains 51 managed controls. Evidence must bind
the reviewed corpus file hash and report exactly
`managed_positive_count=51` and `managed_near_miss_count=51`; publication fails
if the IDs or counts differ.

For each active managed rule verify:

- exact rule ID and rule version;
- configured and effective action;
- priority and override state;
- expected HTTP result and whether upstream was reached exactly zero or one
  time;
- exactly one ordered rule outcome for that ID in local Activity; and
- an identical outcome, request ID, policy version, bundle version, device ID,
  and evidence proof in admin Activity.

Also prove:

- [ ] managed Monitor permits and reports;
- [ ] managed Block denies before upstream;
- [ ] Disabled produces no match/outcome;
- [ ] a tenant-wide and per-rule override changes effective action without
  erasing configured action;
- [ ] a role exclusion suppresses only the excluded assigned role;
- [ ] lower numeric priority wins across managed and custom sources;
- [ ] equal-priority Block beats Monitor while both outcomes remain recorded;
  and
- [ ] equal-priority, equal-action lexical ordering is deterministic.

Create, review, publish, and test real custom rules in the production QA portal,
not only fixture-injected rules:

1. a unique keyword Monitor rule;
2. a different unique keyword Block rule;
3. an application-scoped rule;
4. a role-scoped exception;
5. a data-type condition and exception;
6. managed/custom priority collision cases; and
7. an edited active rule that atomically replaces its prior version.

Use names prefixed with the candidate version and run ID. Exercise Create to
Draft, Submit to Pending approval, Approve to Active, Edit/replace to Active
version 2, Disable, and Archive without bypassing review. Every action must use
the same hashed lineage, record its rule version and a strictly increasing
policy revision, and carry the canonical descriptor hash. Version 1's
descriptor remains stable until the edit; the replacement descriptor differs
and matches the final qualified custom case. Record a unique lifecycle action
ID from the admin API/history correlation for every transition. Hash the
dedicated QA tenant identifier and stable pseudonymous admin actor subject.
After each history event, record a separate unique client observation ID and
the exact signed policy/bundle pair fetched by the enrolled client; all six
pairs must differ. Do not label the admin action itself as device Activity.
Also record seven positive and seven negative traffic request IDs. Verify an
AI-authored proposal also requires current
human review if that feature is in the release scope. At cleanup, archive or
disable the run's rules and restore the baseline effective configuration;
immutable publication history is expected to remain.

## Activity acceptance

For every traffic case, correlate the local request ID to exactly one admin
portal event. Filter **Activity** by **macOS client** and the QA device.

The production event must show, as applicable:

- source `macos` / label **macOS client**;
- exact device ID and client version;
- controlled host and path, provider/model, status, duration, streaming flag,
  and token counts;
- allow/monitor/block verdict and application evidence;
- ordered matched-rule IDs and full rule outcomes;
- policy version and bundle version matching the client's active signed bundle;
  and
- device-bound signed evidence accepted as client-reported policy-verified
  evidence.

Block cases must produce no upstream hit. Monitor/allow cases must produce
exactly one controlled upstream hit. Retry/refresh behavior must not duplicate
the Activity request ID. Content capture is enabled by default, so controlled
QA prompts and responses must appear in the gateway event. When the deployment
explicitly sets `AIFW_DEMO_CAPTURE_CONTENT=0`, `user_prompt` and `ai_response`
must instead be empty and absent from exported QA evidence.

Capture Activity promptly because the production view retains only a bounded
recent process buffer. Screenshots are supplemental; prefer a sanitized JSON or
CSV export with credential and content scanning.

## Restart, offline, and recovery

- [ ] `launchctl kickstart -k gui/<uid>/ai.webcook.wcf-client` starts the exact
  installed binary, keeps the same device ID, restores the authenticated
  last-known-good bundle before PAC availability, and opens no browser.
- [ ] Logout/login and a full Mac restart produce the same result with no setup
  UI.
- [ ] A crash is restarted by `KeepAlive` without a duplicate client or rapid
  crash loop.
- [ ] Killing the active routing broker or environment watchdog restores the
  protected journal, causes the package-managed LaunchAgent—not a foreground
  client—to shut down and restart automatically, reacquires a fresh lease, and
  produces exactly one controlled upstream hit and one matching local/admin
  Activity event. The harness must not manually restart the client, and the
  replacement PID must remain stable beyond the 30-second launchd throttle.
- [ ] With the gateway unreachable, a restart restores and enforces the same
  valid cached policy. Recovery destinations remain direct.
- [ ] A corrupt, wrong-tenant, wrong-device, wrong-App-ID, wrong-gateway,
  bad-signature, or future-unsupported cached bundle is rejected.
- [ ] An invalid online bundle does not replace the active or persisted
  last-known-good bundle.
- [ ] When exact CA trust is missing, startup clears WCF-owned routing and does
  not claim TLS/enforcement readiness.
- [ ] Fail-open and fail-closed policy-unavailable behavior matches the signed
  posture in controlled fixture phases; an outage with a valid LKG continues
  enforcing that LKG.

Do not simulate production gateway failure by restarting or firewalling shared
production infrastructure. Use the mock native gate for destructive failure
injection and a client-local, reversible reachability control for the approved
production recovery check.

## Update and upgrade

Test an installed prior package to the exact candidate package. Normally the
prior artifact is a lower Developer ID/notarized `.pkg`. Candidate `1.0.224`
has the single reviewed raw `v1.0.223` bootstrap described above; verify its
exact bytes, universal slices, absent codesigning, and rejected Gatekeeper
assessment before installation, without claiming that raw artifact was signed:

- [ ] the old client shows an update only when the published manifest contains
  the applicable macOS artifact;
- [ ] the dashboard update link is immutable and selects the schema-v4 `.pkg`;
- [ ] the downloaded package repeats checksum, signature, Gatekeeper, and
  stapler validation;
- [ ] installing the package replaces the stable binary and invokes the new
  binary's transactional `--install` only for an already loaded exact WCF
  LaunchAgent, including migration of the exact v1.0.223 0644 secret-argument
  plist to the private argument-free schema;
- [ ] device ID, enrollment, CA fingerprint/ownership, LKG, role, and routing
  survive;
- [ ] the portal reports the candidate version and receives fresh candidate
  Activity; and
- [ ] downgrade, interrupted install, and failed post-install restart behavior
  is documented and leaves recoverable state.

Current client code is notification-only: **Download update** opens the package
URL and does not install it. The portal does not expose its legacy in-process
`auto_update` setting because no signed client policy consumes that field. If automatic
installation is a parity requirement, leave that gate failed until code and a
native rollback-safe test exist. Otherwise release notes and UI must accurately
state manual package installation.

## Uninstall, evidence capture, and production cleanup

Capture final Activity and device evidence before revocation or teardown. Then,
as the enrolled user, run the protected uninstaller delivered for the exact
release:

```sh
"/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall"
```

The native harness must invoke this installed command, not a source-tree copy.
If the published package does not make the version-bound entry point available
without a source checkout, keep the public uninstall and release gates failed.

- [ ] The owned LaunchAgent is booted out and its private plist removed.
- [ ] Every WCF-owned PAC and launchd environment value is absent.
- [ ] The preflight foreign routing/environment snapshot is unchanged.
- [ ] The exact owned Keychain trust setting and certificate are absent; all
  foreign certificates and trust remain.
- [ ] Enrollment config, refresh/access credentials, CA private material, trust
  ownership/cleanup markers, LKG, and quota state are absent.
- [ ] Package executable, installed uninstaller, both command symlinks,
  `/Applications/WebCook Firewall.app`, and receipt are absent; `/Applications`
  still has the exact safe metadata recorded before installation.
- [ ] Ports 8400/8401 and the WCF process are absent after a settle period.
- [ ] Remaining diagnostic logs are classified under retention policy and
  contain no App ID, tokens, account password, foreign proxy URL, raw prompt,
  or response.
- [ ] The final native routing/Keychain snapshot equals the sanitized preflight
  snapshot.

After local cleanup and evidence capture, revoke the QA device using the
tenant-scoped authorized admin operation if the run's change approval calls for
revocation. Verify its access token and refresh family are rejected and it no
longer appears as active. Revocation leaves a durable tombstone; do not attempt
database deletion and do not delete the long-lived QA account or organization.

Restore macOS traffic mode, exclusions, fail-safe posture, application mode,
role assignments, overrides, and custom-rule effective state to the recorded QA
baseline. Record the final policy revision and have a second reviewer compare
it with the intended baseline.

## Evidence bundle

Store evidence in a new private directory, mode `0700`, outside browser profiles
and client state. A successful `result.json` should bind at least:

- candidate tag, commit, version, package/binary SHA-256 and byte size;
- signing identities, notarization/staple/Gatekeeper results;
- host OS version, hardware architecture, translated/native status, and user
  class;
- hashes of QA harness and corpus inputs;
- exact extension ZIP SHA-256/version plus two-profile install method, 242
  policy cases, 170 usage events, 384 sensor events, and restart result;
- local/mock and production gate results as separate booleans;
- device ID, request IDs, policy/bundle versions, rule IDs, and sanitized
  Activity assertions;
- LaunchAgent, routing, trust, restart, offline, upgrade, and cleanup results;
- starting and restored production policy revisions; and
- cleanup success plus any retained log classification.

Do not include the App ID, access/refresh tokens, passwords, browser session
storage, `client-config.json`, CA private key, raw Keychain/PAC exports, foreign
proxy values, or protected prompt/response text. Run a credential/content scan
over the complete evidence directory before upload. If cleanup or redaction
fails, mark the result failed and retain the disposable Mac for investigation.

## Release decision

Release and production rollout remain blocked until all applicable boxes above
are checked for the exact candidate. In particular, these are distinct gates:

1. automated Go and contract tests;
2. native package journey with a disposable mock gateway;
3. Developer ID signing, Apple notarization, stapling, and Gatekeeper;
4. supported OS/architecture coverage;
5. real local-dashboard enrollment into the dedicated production QA tenant;
6. complete managed/custom rule, application, routing, browser/native traffic,
   exact two-profile Chrome extension traffic, and admin Activity evidence;
7. restart/offline/upgrade/uninstall and exact cleanup; and
8. green release CI with manifest assurance bound to the same package digest.

Do not publish, move the final release tag, or set `native_validation=passed`
while any required gate is missing, skipped, executed against another binary,
or supported only by an unredacted/credential-bearing evidence bundle. An
internal immutable candidate reference used by the two-phase process below is
not a release and must not be advertised as one.

### Immutable two-phase publication

Apple signing, installer signing, timestamping, notarization, and stapling make
candidate package bytes non-reproducible. Do not rebuild a package after QA and
do not ask production, prior-upgrade, or lab-matrix QA to attest a digest that
will be created later.

1. The candidate workflow builds the exact signed, notarized, stapled package,
   runs native qualification with `--level candidate`, runs the real Safari
   phase, and uploads the immutable package plus `candidate-qualification.json`
   and `safari-attestation.json`. It does not publish a release.
2. Production-enrollment, true-prior-version-upgrade, and native lab-matrix QA
   download that exact candidate artifact, verify its
   SHA/signing/notarization identity, execute the applicable journey, create
   their bounded sanitized manifest/payload bundle, and sign an attestation
   binding both exact files with the authoritative key for that evidence class.
3. A separate protected publish invocation identifies the original candidate
   workflow run, downloads the unchanged artifact and component evidence,
   imports the referenced evidence bytes, verifies all three detached signatures
   against class-specific fingerprints anchored in reviewed candidate source,
   recomputes every digest/count/identity, and runs
   `deployments/macos/aggregate-qualification.py`.
4. Publication proceeds only if the aggregator proves identical package SHA,
   source commit, version, and build across native, Safari, production,
   prior-upgrade, and lab-matrix evidence. Re-run the aggregator immediately
   before publication and byte-compare its regenerated
   `release-qualification.json` with the retained release attestation.

To start phase two, dispatch the **Release** workflow from the protected source
revision and provide both `candidate_run_id` (the successful tag-push workflow
run's numeric ID) and `release_tag` (strict `vMAJOR.MINOR.PATCH`). The workflow
API record must still show a completed successful `push` run of
`.github/workflows/release.yml` whose `head_branch` is that tag. Candidate
creation deliberately permits the tag to identify the reviewed branch-tip
commit before merge; otherwise the exact signed and notarized bytes could not
undergo production QA before the source reaches `main`. The tag, run commit,
candidate provenance, package digest, and run attempt must all match. The
publish run downloads artifacts by that exact run ID and never rebuilds them.
Approval of the protected environment authorizes qualification and the
dependent publish job; a tag push by itself cannot publish.

After production QA accepts those exact bytes, promote `main` only by a
non-forced fast-forward to the already tagged candidate commit. Do not use a
squash, rebase, or merge operation that creates another source commit. The
candidate commit must then remain the exact current `main` commit at dispatch
and throughout the protected publication window. The workflow fails closed
unless the strict candidate version is newer than every other repository
semver tag, published GitHub release, and R2 latest marker. An exact
same-version rerun is accepted only when commit, manifest, and all published
asset bytes/digests are identical. Manual publications are globally serialized;
immutable R2 tag objects use conditional create, and the GitHub release remains
a recoverable workflow-owned draft while those objects are published. The
workflow re-reads current `main`, GitHub release authority, and R2 authority
immediately before making that draft public, checks them again immediately
afterward, revalidates again immediately before the `latest/version.json` ETag
compare-and-swap, and checks once more after the CAS. Drift before the CAS fails
without advancing the marker and returns a release made public by that run to
draft when its exact workflow ownership is still provable. Immutable tag bytes
may remain as safe, unreachable orphan objects for an authorized rerun.

GitHub merges and R2 updates cannot participate in one atomic transaction.
Required reviewers must therefore hold a protected change freeze on `main`,
release tags, GitHub release metadata, and release-bucket writers from final
publication approval until the post-CAS check succeeds. The checks narrow and
detect the non-atomic window; they do not make a concurrent merge impossible.
If drift first becomes visible after the CAS, the workflow re-drafts the exact
release it published when safe, fails, and requires operator reconciliation of
the already-committed R2 marker. Bucket policy must reserve writes to these keys
for the protected workflow role.

`version.json` is the only mutable-prefix commit marker. The repository
installer reads `latest/version.json`, resolves its strict tag, and then reads
the manifest, checksum set, and artifact only from that immutable tag prefix;
it also rechecks that the pointer did not change during download. The download
dashboard may briefly read the old marker with a newly staged mutable checksum
set before the CAS. Its marker-digest and immutable-prefix comparisons must
then return metadata unavailable (fail closed), never a staged download. Retry
after publication completes; do not weaken either comparison to hide this
bounded availability window.

`validate-qualification.py` can produce only `native` or `candidate` assurance.
It cannot produce release assurance from booleans in `result.json`. Only the
five-component aggregator can emit `full_parity_qualified=true`.
