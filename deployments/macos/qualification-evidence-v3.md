# macOS qualification evidence v3

The release aggregator accepts production evidence only under these contracts:

- attestation: `macos_production_enrollment_v3`
- manifest: `macos_production_e2e_manifest_v3`
- payload: `macos_production_e2e_cases_v3`

Evidence generators must emit the exact fields defined by
`PRODUCTION_FIELDS`, `PRODUCTION_MANIFEST_FIELDS`, and
`PRODUCTION_PAYLOAD_FIELDS` in `aggregate-qualification.py`. Unknown and
duplicate fields remain fatal.

The production evidence directory contains exactly five files:
`manifest.json`, `cases.json`, `desktop-activity-import.json`,
`macos-production-extension-import-receipt.json`, and
`routing-watchdog-summary.json`. The manifest and detached production
attestation bind the exact receipt/summary bytes and their important corpus
digests. The aggregator rejects a missing or extra file even when all other
evidence is valid.

The desktop receipt is produced from five privately retained raw captures. It
binds exact signed desktop bundle wires, the production JWKS, the complete
51-managed/seven-custom rule inventory, local and fully paginated Admin
Activity, and the complete controlled-upstream hit/absence oracle. The
extension receipt separately binds eight raw captures, ten signed
profile/phase bundles, the same 51/7 inventory, 260 real Chrome results, 170
usage uploads/upstream hits, 90 blocked-case absences, and the clean
source-pinned verifier/toolchain. The aggregator reconstructs the exported
extension fragment and signed inventory and requires the extension and desktop
JWKS digests to be identical.

The watchdog summary must be the production-only
`macos_production_routing_watchdog_evidence_v1` contract for
`all_plus_exclusions` and
`tooling_contract=macos_production_canonical_tools_v1`. Mock-tool summaries
carry an explicitly unqualified contract and cannot satisfy the aggregate.
The production summary proves eight logical OpenAI/ChatGPT-family DIRECT
classifications, six credential-free live HTTPS responses, eight near-boundary
PROXY controls, no matching local Activity, authenticated finish, client
quiescence, and safe cleanup. Its `event_log_sha256` points to the mode-0600 raw
JSONL retained privately by QA; raw logs and private ID maps do not enter the
release artifact.

## Native package and extension binding

The candidate workflow emits
`macos_desktop_package_native_attestation_v2`. It binds both the exact
`wcf-client-macos-universal.pkg` and the exact `wcf-sensor-chrome.zip` used by
the native product journey. The extension identity includes its SHA-256,
manifest version, and extension version; the validator independently parses a
bounded, release-shaped ZIP and compares the retained extraction record.

The Chrome component qualifies only when two isolated Google Chrome profiles
bootstrap the unpacked candidate through their isolated DevTools endpoint and
click the exact extension’s normal Developer mode **Reload** button. The helper
requires an unload/load lifecycle and unchanged extension identity. Profiles
then restart without `--enable-unsafe-extension-debugging`, `--load-extension`,
`--disable-extensions-except`, or any repeated installation call. Each profile executes the exact 121-case
desktop oracle: all 51 managed positives and 51 near-misses, seven custom
positives and seven custom controls, application/rule-control facets,
exception bypass, and priority ordering. The combined evidence must report
242 cases, 170 usage events, 384 sensor events, unique profile devices, signed
policy/JWKS refresh, telemetry receipt, restart restoration, cleanup, and App
ID removal from retained evidence.

The release aggregator carries this extension digest and version into the
full-parity attestation. Publication re-hashes the downloaded candidate-run
ZIP and checks its root MV3 manifest against that attestation. Therefore a
different ZIP, a unit-test-only result, a desktop-only result, or a command-line
loaded browser cannot inherit the native pass.

Production QA must independently repeat the extension journey. The v3
production attestation, manifest, payload, native attestation, and final
`macos_full_parity_release_v3` result all repeat the exact extension filename,
archive SHA-256, source-pinned extension version, MV3 value, and manifest name.
The aggregator also opens and bounds the exact ZIP supplied to both release
validation passes; matching self-declared digest strings are insufficient.

`extension_profiles` contains exactly two ordered, distinct one-way profile
identities and two distinct one-way extension-device identities. Each profile
and device identity must also differ from the production tenant identity and
desktop-device identity; one observed identity cannot be relabeled into
another domain. Each profile
must record Developer-mode UI reload after scoped CDP bootstrap (`macos-ui`), restart,
`traffic_surface=chrome_extension`, and
`admin_activity_source=extension`. A desktop/PAC browser row whose Activity
source is `macos` remains valid desktop evidence, but it cannot satisfy this
extension gate.

Each profile carries five exact signed policy/bundle identities (`initial`,
`monitor`, `denylist`, `allowlist`, and `rule-controls`), 121 ordered main
receipts, and nine ordered application/rule-control phase receipts. Main
receipts are the baseline, every reviewed managed positive and near-miss,
every seven-class custom positive and near-miss, three condition-facet
controls, and exception bypass. Every receipt is bound to its profile index
and exact taxonomy, rule/input hash, signed policy phase, observed action,
the exact policy and bundle versions for that phase, unique evidence ID,
optional unique usage request ID, and exact unique sensor event IDs. Activity,
usage, and sensor flags are checked against those IDs and the independently
derived action; no ID may reuse a desktop request or another profile's
evidence. A receipt from an earlier or later signed bundle cannot be relabeled
as belonging to a different phase.

To keep the signed, secret-delivered payload bounded, the exported QA record
uses the exact deterministic IDs required by the schema
(`ext-pN-install`, `ext-pN-restart`, ordered `ext-pN-rNNN`/`fNN`, and ordered
`ext-pN-sNNN`). These are privacy-safe evidence-record identities assigned to
the observed install, restart, and sensor records during review. Allowed usage
receipts still carry the exact canonical UUID shown by production Admin
Activity. The authority must retain its controlled mapping to the raw observed
sensor records; inventing sequential IDs without those observations is not
valid QA evidence.

The aggregator reconstructs the 121-case corpus from the reviewed managed
corpus plus the seven canonical custom descriptors. It derives one or two
sensor receipts and zero or one usage receipt per case, then does the same for
the nine fixed phase cases. The result must be exactly 85 usage and 192 sensor
events per profile (170 and 384 total), 242 main receipts, and 18 phase
receipts. It hashes the complete ordered, profile-bound receipt corpus itself
and requires that digest and every derived count to match the signed manifest
and attestation.

## Privacy-safe behavioral evidence

Do not put raw prompts, responses, custom-rule conditions, destinations,
application identifiers, credentials, or tokens in these files. Hash custom
positive/control inputs as NFC-normalized UTF-8 under
`sha256_utf8_nfc_v1`. Canonical descriptors and ordered rule-ID arrays use
compact, key-sorted UTF-8 JSON before SHA-256.

For every managed rule, emit the SHA-256 of the exact UTF-8 `sample` and
`near_miss` strings in the reviewed managed-rule corpus. The aggregator
recomputes both hashes from that corpus; swapping the two probes is rejected.

The seven custom cases are an exact behavioral matrix: `monitor_action`,
`block_action`, `application_condition`, `role_condition`,
`data_classification_condition`, `exception_bypass`, and
`priority_override_order`. The aggregator owns their action distribution,
priorities, override flags, condition/exception facets, versions, and expected
match order. The generator reports observed requests, upstream hits, Activity
checks, canonical input hashes, and the recomputed descriptor hash. Equivalent
or reordered cases do not qualify.

Every desktop browser and managed/custom traffic row is bound to
`activity_source=macos`, the production desktop-device SHA-256, and the exact
initial signed policy/bundle pair. Its request UUIDs must be the UUIDs observed
in local and Admin Activity; a row copied from an extension device, another
desktop device, or another signed bundle is rejected.

Application evidence is three ordered positive/control pairs. The same hashed
listed and unlisted applications are exercised under `monitor_only`,
`denylist`, and `allowlist`; the aggregator, not the evidence producer, defines
the required outcomes. Each row also carries `activity_source=macos`, the exact
desktop-device SHA-256, and its observed signed policy/bundle pair. The three
pairs must be distinct so results cannot be copied across policy phases.
Routing evidence similarly uses paired AI/non-AI probes
for `ai_only` and `all`, then an exclusion-member/exclusion-near-miss pair for
`all_plus_exclusions`. The latter carries the digest and actual count of the
active signed exclusion set; there is no fixed recovery-host count. Routing
rows have the same exact macOS source/device binding and require three distinct
observed signed policy/bundle pairs.

The custom lifecycle is one hashed lineage with ordered transitions
`create`, `submit`, `approve`, `edit_replace`, `disable`, and `archive`.
Policy revisions must strictly increase. Version 1's descriptor stays stable
through approval; `edit_replace` advances to version 2 with a different
descriptor that exactly matches the qualified custom case. A lifecycle row is
an admin-policy-history observation, not a device-originated Activity event:
`action_id` is the exact admin API/history correlation UUID, while
`tenant_id_sha256` and `admin_actor_subject_sha256` bind the tenant and one
stable pseudonymous admin actor. A separate unique `observation_id` records an
actual client fetch after that history event, with
`observation_source=signed_client_bundle_after_admin_policy_history` and a
unique observed policy/bundle pair. The actor, tenant, desktop device,
extension devices, and browser-profile identities must remain distinct; a
generator must not invent a desktop device association for an admin action.

Because application and routing cases now contain two requests each,
`activity_request_count` must include both IDs. It also includes both IDs for
every managed/custom case and each browser request.
Extension usage request IDs and sensor evidence IDs are intentionally counted
in their separate derived extension metrics, while still sharing the global
uniqueness set so they cannot reuse any desktop request ID.

## Prior-release bootstrap

Prior-upgrade evidence uses the v2 attestation/manifest/lifecycle contracts,
adds `previous_package_size`, and includes `prior_release_bootstrap` in all
three signed objects. Normally that field is `null`, and the previous artifact
must be a lower-version Developer ID/notarized `.pkg`.

The one historical exception is enabled only with:

```sh
--prior-release-bootstrap deployments/macos/prior-release-bootstrap.json
```

The reviewed config and each signed evidence object must exactly identify
`drawrowfly/walter` tag `v1.0.223`, commit
`af067af2cbca1688d6802f4fed17ed61cc593cc8`, raw universal asset
`wcf-client-macos-universal`, its reviewed SHA-256 and byte size, absent
codesigning, rejected Gatekeeper assessment, and `unsigned_raw_binary` trust.
The exception applies only to candidate `1.0.224`; it cannot authorize
`1.0.225` or later.
