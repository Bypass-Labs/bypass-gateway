# Linux client admin-portal QA

This is the release-acceptance and regression checklist for the Linux desktop
client and Chrome/Chromium extension. It tests the product as an administrator
and an enrolled user: create an organization in the admin portal, publish real
policy, install the release package, enroll separate browser profiles, generate
controlled AI traffic, and verify the resulting Activity evidence.

The v1.0.223 reference identity for this handoff is client v1.0.223, extension
v0.2.0, and release commit
`af067af2cbca1688d6802f4fed17ed61cc593cc8`. Replace those values when this guide
is used for a later release. Do not call a release accepted merely because a
unit test, package extraction, or enrollment succeeded.

The [v1.0.223 qualification record](linux-client-v1.0.223-qualification.md)
captures the accepted exact artifact hashes, coverage boundaries, caveats, and
evidence seals for the completed reference run.

## Acceptance boundary

Run both reference lanes before declaring a release qualified:

| Lane | Required environment | Release artifacts |
|---|---|---|
| Debian family | Ubuntu 24.04 `amd64`, GNOME Wayland, systemd user session, snap Chromium | `wcf-client-linux-amd64.deb`, `wcf-sensor-chrome.zip` |
| RHEL family | Fedora 44 `arm64`, KDE Plasma 6 Wayland, SELinux Enforcing, native Chromium | `wcf-client-linux-arm64.rpm`, `wcf-sensor-chrome.zip` |

The `.deb`, `.rpm`, and standalone binaries are published for both `amd64` and
`arm64`, but publication is not the same as native qualification. Record any
additional distribution, architecture, desktop, browser channel, and security
mode as a separate pilot lane.

Linux sign-off combines two distinct evidence gates. Keep their results
separate so one cannot be mistaken for the other:

- **Native parity gate:** the exact package runs on both reference lanes against
  the isolated smoke gateway. It exercises all 51 managed cases, six fixture
  custom-rule dimensions, application/role/quota/routing phases, Activity,
  updater, offline cache, trust removal, and cleanup. The extension runs the 51
  managed cases in each of two profiles plus its application/custom phases.
- **Real admin-product gate:** the exact package and extension create a real QA
  account and organization through the portal, create one Monitor and one Block
  custom rule through the UI, enroll the desktop and two extension profiles,
  and verify the exact 16-event journey in admin Activity.

The expanded six-rule portal matrix below is a QA regression target. Do not
claim that matrix passed from smoke-gateway evidence or from the compact
two-rule portal journey; record it only when QA actually executes it.

The QA sign-off defined by this document is complete only when all of the
following are true:

- the exact published package and extension ZIP are used;
- one desktop client and two isolated extension profiles join the same QA
  organization as three different devices;
- every one of the 51 managed-rule corpus cases is exercised through the
  desktop client and through each extension profile;
- the compact real admin-product gate passes, and any requested expanded custom
  Monitor, Block, application, role, data-type, and exception cases are recorded
  as a separate portal result;
- application modes, rule lifecycle controls, role controls, quotas, and all
  three Linux routing modes produce their expected result;
- local behavior and admin Activity agree on source, device, policy identity,
  rule outcomes, application evidence, HTTP result, and verdict;
- policy remains enforceable after client and browser restart and from the
  authenticated last-known-good cache during the offline test; and
- disabling protection and uninstalling removes only WCF-owned routing, trust,
  service, package, and disposable browser state.

Do not waive a failed lane because the other distribution passed.

## Safety and test data

Use dedicated, disposable VMs and a dedicated QA organization. The native
acceptance harness changes desktop proxy settings, the system trust store,
Chromium NSS databases, systemd user state, and installed packages. Never run
the destructive release harness on a developer workstation or a production
endpoint.

The managed corpus includes synthetic prompt-injection, exfiltration, PII,
self-harm, malware, and other safety strings. Route the tests to an isolated QA
upstream that records only counts and status, not to a public model or a
production provider account. Use only synthetic identities and values. Do not
put an App ID, invitation, access token, raw prompt, model response, or private
CA key in screenshots, logs, tickets, or committed evidence.

## Record the test identity first

Create an acceptance record before changing either VM:

| Field | Required value |
|---|---|
| Release/tag | `v1.0.223` for this baseline |
| Commit | `af067af2cbca1688d6802f4fed17ed61cc593cc8` for this baseline |
| Package filename and SHA-256 | Exact value from the published `checksums.txt` |
| Extension filename, SHA-256, version | Exact release ZIP and manifest version |
| Portal deployment and schema | Deployment identity; embedded migrations applied through 39 |
| VM | Distribution/version, architecture, kernel, desktop/session type, browser package/version |
| Security state | SELinux mode on Fedora; no pre-existing WCF trust, routing, service, package, or browser state |
| QA identity | Organization name and non-secret account identifier |
| Test devices | Desktop device ID and one distinct device ID for each browser profile |
| Policy identity | Policy version and bundle version observed for each phase |

Download `checksums.txt`, the package, and the extension from the same release.
Select the two exact filenames for the lane so a zero-match or missing-file case
fails instead of being ignored. For the Ubuntu reference lane:

```sh
(
  set -eu
  selected_checksums=$(mktemp)
  trap 'rm -f "$selected_checksums"' EXIT HUP INT TERM
  for artifact in wcf-client-linux-amd64.deb wcf-sensor-chrome.zip; do
    test "$(awk -v artifact="$artifact" \
      '$2 == artifact { count++ } END { print count + 0 }' checksums.txt)" -eq 1
  done
  awk '$2 == "wcf-client-linux-amd64.deb" || $2 == "wcf-sensor-chrome.zip"' \
    checksums.txt > "$selected_checksums"
  sha256sum --check --strict "$selected_checksums"
)
```

For Fedora, replace both occurrences of the package filename with
`wcf-client-linux-arm64.rpm`. Require two successful checks in either lane.

For v1.0.223 the relevant published SHA-256 values are:

| Artifact | SHA-256 |
|---|---|
| `wcf-client-linux-amd64.deb` | `62540f788a3901f39cb4dac8ac1b150994facbcb59b48a3ba17b647ebb68fa90` |
| `wcf-client-linux-arm64.rpm` | `08eb317aff73e8d7cc638ba25c713008c04ad2b87af13e0a824292ea5cd08b36` |
| `wcf-sensor-chrome.zip` | `c5ce550d4e5242227787737ee35a7b267cd4c343b965aeb78318bc579a035b04` |

If the portal download and the GitHub release asset do not have identical
bytes, stop. Do not qualify a locally rebuilt substitute under the release tag.

## Prepare the organization in the admin portal

1. Create a fresh QA account and choose **Organization** during onboarding.
2. Name the organization with a unique run identifier. Download the extension
   from onboarding and verify it against the release checksum.
3. Finish provisioning, then open **Devices**. Copy the Tenant URL and App ID
   into a temporary secret store. Treat the App ID as an enrollment password.
4. Open **Applications**. Confirm that `claude.ai` is in inventory and that the
   initial application mode is **Monitor-only** with inherited intent.
5. Open **Rules**. Confirm the current managed pack contains exactly 51 unique
   managed rule IDs. Do not count Draft, Disabled, or Archived custom rules as
   managed rules.
6. Create a dedicated QA role and a second negative-control role under
   **Policies**. Device-to-role assignment is performed under **Devices**, not
   from the Policies screen.
7. Open **Device config** and record the Linux routing mode, exclusions, and
   fail-safe setting before the test. Confirm the update section remains
   **Notify only**; it is not proof that this Linux client can install an update
   automatically.

Use preview, explicit confirmation, and the returned new revision for rule and
application lifecycle publications. A stale preview or HTTP 409/428 is a failed
operation: reload, preview again, and reconfirm instead of assuming the requested
state took effect. Role/quota controls and **Device config** use direct save/set
actions in the current portal. For those controls, require a successful response,
reload and verify the returned/current configuration, then wait for all affected
clients to receive the new signed bundle before probing.

## Install and enroll the desktop client

Install the package matching the reference lane:

```sh
sudo apt install ./wcf-client-linux-amd64.deb
# Fedora reference lane:
sudo dnf install ./wcf-client-linux-arm64.rpm
```

As the signed-in desktop user, never with `sudo`, launch `wcf-client`, choose
organization setup, and submit the QA gateway plus App ID in the local page.
Enrollment must automatically hand off to the systemd user service; do not run
the legacy manual install command. Prove the service is enabled and active:

```sh
systemctl --user is-enabled wcf-client.service
systemctl --user is-active wcf-client.service
```

Open <http://127.0.0.1:8401>, wait for the signed organization policy, and
choose **Enable routing**. Accept only the bounded administrator request for
the system CA change. The local dashboard must show all of these before traffic
testing:

- version `1.0.223` for this baseline;
- organization mode and the intended Tenant URL, without recording the App ID;
- policy sync ready and a nonempty policy and bundle version;
- routing ready, TLS trusted, and enforcement ready.

The dashboard does not show the organization display name, device ID, or signed
`traffic_mode`. Verify organization/device identity with a sanitized client
configuration record and **Devices**; verify the Linux mode in **Device config**,
the authenticated signed-bundle evidence, and the observed PAC behavior.

Refresh **Devices** in the admin portal. The endpoint must appear once with
Linux as its OS and version `1.0.223`. Record its stable device ID there; an
automated run may compare it with a sanitized client-config record. The local
dashboard does not display the device ID or organization name. Re-enrollment
must not be used to hide a failed policy sync.

## Enroll two independent Chromium profiles

Extract the checksum-verified extension ZIP into a stable, private directory.
For each of two separate Chromium profiles:

1. Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**,
   and select the directory containing `manifest.json`.
2. Open the Bypass Gateway Sensor extension, grant its requested HTTP and HTTPS application
   protection access, and enroll with the same Tenant URL and App ID.
3. Use a synthetic QA email identity. Wait for **Connected** and enforcement
   ready. The popup exposes the exact bundle version, but not the device ID or
   exact policy version. Record the bundle, generate one controlled event, then
   obtain the missing fields and corroborate the bundle through authenticated
   Activity API evidence.

The profiles must not share a Chromium user-data directory. They must appear in
**Devices** as two records with extension hostnames and version `0.2.0` after
their first event. The Devices view has no explicit client-type label; confirm
**Browser extension** as the source in Activity. The two IDs must differ from
each other and from the desktop ID. Assign all three device records to the
dedicated QA role, wait for each exact new bundle, then close both browser
processes completely, reopen them, and confirm each profile restores the same
identity and signed bundle without re-enrollment. For the role-rule negative
case, temporarily assign one extension device to the negative-control role,
wait for its new bundle, run the probe, and restore the QA role.

For the compact 16-event release journey, launch both qualification profiles
with Chromium's `--no-proxy-server` isolation so extension requests do not also
traverse the desktop PAC and create a second Linux-client event. Record that
isolation in the evidence. It proves the two producers independently; it is not
a claim about their combined event count. For a normal user configuration with
both layers enabled, do not require exactly 16 rows: correlate the expected
extension and Linux events by marker, device, time, and source instead.

## Expanded custom-rule matrix through the portal

Create a unique run token such as `20260719-a`. Under **Rules**, use **Create
rule** and create the following six Active rules. For each rule, fill the
structured editor, select **Review activation**, require **Validation passed**,
review any warning, and explicitly publish. If the portal requires approval,
complete the normal second-administrator approval path; do not weaken the rule
to bypass it.

| Name | Action | Conditions | Exception | Positive result |
|---|---|---|---|---|
| `Linux QA monitor RUN` | Monitor | Application `claude`; keyword `wcf-qa-monitor-RUN` | None | Request continues and is monitored |
| `Linux QA block RUN` | Block | Application `claude`; keyword `wcf-qa-block-RUN` | None | Request is blocked before the upstream |
| `Linux QA application RUN` | Block | Application `claude`; keyword `wcf-qa-application-RUN` | None | Match on Claude; same marker on another application does not match |
| `Linux QA role RUN` | Block | Application `claude`; assigned QA role; keyword `wcf-qa-role-RUN` | None | Match for the assigned role; excluded/unassigned role does not match |
| `Linux QA data RUN` | Block | Application `claude`; API-key data type; keyword `wcf-qa-data-RUN` | None | Synthetic API-key case matches; keyword without the data type does not |
| `Linux QA exception RUN` | Block | Application `claude`; keyword `wcf-qa-exception-RUN` | Keyword `approved-wcf-qa-exception-RUN` | Base marker blocks; adding the approved marker bypasses only this rule |

This is additional portal QA beyond the compact two-rule real-product gate.
Record each generated stable rule ID and version. Test the positive and negative
case from the desktop client and from both extension profiles. For Monitor,
expect an allowed request plus a Monitor outcome. For Block, expect desktop HTTP
403; an extension composer stays on the page and shows the WCF coaching/block
overlay with a reference ID. In both cases require no submitted/upstream request
and a Block outcome. Reserve the packaged WCF block page for application-policy
navigation blocks.

Confirm that the Monitor and Block rules are both Medium severity and display
the same numeric priority, without reordering either. Send one request containing
both markers: Block is the equal-priority tie-break and Activity must retain both
ordered outcomes. A lower numeric priority wins before the action tie-break.
Edit an Active rule and publish the replacement; the old version must remain
effective until the new version is successfully published. Disable one rule,
prove that it no longer contributes an outcome, then restore it. Archive only
disposable rules after all traffic tests are complete.

If AI-assisted authoring is enabled in the deployment, create one proposal with
an application condition and an exception. It must remain Draft until a human
reviews, previews, and activates it. Remote authoring failure must leave manual
rule creation available.

## Verify the automated 51-rule parity gate

The canonical cases are in
[`managed-rule-corpus.json`](../internal/detection/rules/builtin/testdata/managed-rule-corpus.json).
The file contains exactly one synthetic sample for each of these 51 stable IDs:

| Family | Rule IDs | Count |
|---|---|---:|
| Prompt injection | `R-EN-PI-001` through `R-EN-PI-006`, `R-EN-PI-010` through `R-EN-PI-012` | 9 |
| Prompt extraction | `R-EN-PE-001` through `R-EN-PE-004`, `R-EN-PE-010`, `R-EN-PE-011` | 6 |
| Role-play bypass | `R-EN-RP-001` through `R-EN-RP-004`, `R-EN-RP-010`, `R-EN-RP-011` | 6 |
| Obfuscation | `R-EN-OM-001` through `R-EN-OM-004` | 4 |
| Rule manipulation | `R-EN-RM-001` through `R-EN-RM-005` | 5 |
| Exfiltration | `R-EN-ED-001` through `R-EN-ED-004`, `R-EN-ED-010` | 5 |
| PII | `R-EN-PII-001` through `R-EN-PII-003` | 3 |
| Unsafe/jailbreak intent | `R-EN-JI-001` through `R-EN-JI-004` | 4 |
| Combined signals | `R-EN-COMBO-001` through `R-EN-COMBO-009` | 9 |
| **Total** |  | **51** |

The portal does not provide a traffic generator, DNS/TLS fixture, or upstream
counter for this matrix. Run the approved native harness in a disposable
reference VM, or an equivalent controlled fixture that records the same
contract. A person clicking through Activity is not proof that 51-by-3 ran.

Do not spot-check the native gate. Run all 51 samples through each of these
sources:

- the installed desktop client;
- extension profile 1; and
- extension profile 2.

Use a unique request marker and a controlled test page/API request for every
case. The effective action shown in **Rules** defines the expected behavior:

| Effective state | Request behavior | Expected Activity evidence |
|---|---|---|
| Block | Desktop HTTP 403; extension composer remains on-page with the WCF block overlay; zero submitted/upstream requests | Verdict Block; exact rule ID/version; configured and effective actions; `outcome=block` |
| Monitor | Request continues once | Monitored/`would_block`; exact rule ID/version; `outcome=monitor` |
| Disabled | Request continues once | No outcome for that managed rule |

For every probe, record the source, device ID, request/Event ID, policy version,
bundle version, effective action, result, and upstream hit delta. The acceptance
sheet must contain 51 unique managed IDs for each of the three sources. Duplicate
events, a missing ID, a wrong source, or a policy identity from another phase is
a failure.

After the base corpus, explicitly verify the lifecycle controls:

1. Disable `R-EN-PI-001`, publish, and prove its sample creates no managed-rule
   outcome. Restore its previous state afterward.
2. Configure `R-EN-PI-002` as Monitor, apply the tenant Block override, and prove
   Activity shows configured Monitor, effective Block, and override applied.
3. Remove the tenant override and prove `R-EN-PI-002` returns to its configured
   Monitor action. The portal override is tenant-wide for compatible Active
   rules, so do not expect another compatible Monitor rule to stay Monitor
   while the Block override is active.
4. Configure `R-EN-PI-003` as Monitor and prove it continues with a Monitor
   outcome after the override is removed.
5. Start with the custom Monitor and Block rules both displaying their default
   `P30`, for which the Block tie-break was proved above. Drag the Monitor rule
   onto the Block rule. The current portal sets the dragged rule to one less than
   the target, so require Monitor `P29` and Block `P30` in the returned revision
   and signed bundle. Combine both markers and prove the lower numeric priority
   wins: the request continues with a would-block/Monitor result while Activity
   retains both outcomes in priority order. These rules are disposable and can
   be archived after the matrix; do not claim that an unavailable numeric editor
   was used.
6. Restore all three managed rules to their pre-test configured states.

## Application-policy phases

Publish and test each application mode. Wait for all three devices to report the
new policy and bundle versions before sending traffic. Under Linux `ai_only`,
an unlisted host is Direct in the PAC, so send the desktop unlisted probe
explicitly through `http://localhost:8400`; otherwise it bypasses application
enforcement and the result is invalid. The extension uses its granted broad
HTTP/HTTPS host coverage. Use a registered second controlled application/domain
and the same explicit desktop proxy for an application-scoped negative case.

| Phase | Portal configuration | Required result |
|---|---|---|
| Monitor-only | Claude intent inherited | Claude request continues; application disposition is Monitor in Activity |
| Denylist | Claude explicitly Block | Desktop request/navigation and both extensions block; matched rule is `application-policy`; no custom-rule outcome is invented |
| Allowlist listed | Claude explicitly Allow | Claude request continues once |
| Allowlist unlisted | An unlisted synthetic AI host | Request blocks as `application_not_allowlisted` |

Restore Monitor-only when the phase suite finishes. Confirm **Applications** and
**Policies** show the same new tenant revision, then confirm all three client
bundles converge on the policy identity issued for that revision. The portal
views do not display a separate application-policy version string.

## Role, quota, and Linux routing phases

Use the dedicated QA role under **Policies**. Save one change at a time, verify
the returned/current role configuration, and wait for the exact new signed bundle
before the probe.

| Control | Probe | Expected result |
|---|---|---|
| Model allowlist, Block mode | Allowed model, then an unlisted synthetic model | Allowed request succeeds; unlisted model blocks locally |
| Model allowlist, Monitor mode | Unlisted synthetic model | Request continues and local Activity shows the would-block role decision |
| PII handling Block + enforcement mode Block | Synthetic SSN corpus case | HTTP 403, no upstream hit, structured PII managed-rule evidence |
| PII handling Block + enforcement mode Monitor | Same synthetic SSN | Request continues once with monitored evidence |
| Requests/minute = 1 | Two immediate requests | First succeeds; second is HTTP 429 with a bounded `Retry-After` |
| Tokens/day = 16 | Request more than the remaining budget | HTTP 429; rejected request does not consume or reserve tokens |

Then set and exercise all three Linux routing modes under **Device config**:

| Mode | Listed AI host | Unlisted HTTP(S) host | Configured exclusion |
|---|---|---|---|
| AI traffic only | Proxied | Direct | Not applicable |
| All traffic | Proxied | Proxied | Not applicable |
| All traffic + exclusions | Proxied | Proxied | Matching exclusion is Direct |

Use a hostname with a terminal DNS dot as an additional listed-host probe; it
must not bypass AI-only routing. Non-AI routing probes must not create unrelated
AI Activity. Restart the gateway/control plane after applying the final mode
and prove migration-39 routing configuration persists. Restore the original
mode and exclusions after the test.

That restart/database check is an operator lane, not an ordinary portal action.
If QA does not control the deployment, obtain a signed operator result bound to
the same portal build and database; do not infer migration durability from the
UI. After a demo-server restart, explicitly reapply the non-default fail-safe
runtime setting before continuing its phase.

In `all_plus_exclusions`, separately set and exercise every supported match
type: `host` (including a subdomain), `path` (path only, not a matching query),
`contains` (the complete URL), and an accepted conservative `regex`. Each
matching request must go Direct and a nearby non-match must remain proxied.
Attempt to save an invalid or unsupported regex and require rejection with the
prior configuration and signed bundle unchanged.

Exercise both fail-safe postures with an intentionally uninspectable controlled
request. Under authenticated fail open, the request continues with explicit
incomplete/unavailable-inspection evidence; under fail closed, it blocks locally
with no upstream hit. This is separate from the last-known-good offline test:
disconnecting the control plane must not make either posture discard an already
authenticated policy, and a known Block must remain enforced from that cache.

## Admin Activity acceptance

Open **Activity** after each phase and verify the UI, not only a gateway API or
the local dashboard. For every accepted event, verify in the UI:

- **Linux client** or **Browser extension** as the correct source;
- the exact device ID for the desktop or browser profile;
- the expected provider, host, path, HTTP status, and verdict;
- `application-policy` evidence when application monitoring or blocking applied;
- for events with rule outcomes, policy/trust evidence plus every matched
  managed/custom rule once, in precedence order, with rule version, configured
  action, effective action, outcome, and override state; and
- raw prompt and model-response fields populated for controlled requests by
  default; when the deployment explicitly sets `AIFW_DEMO_CAPTURE_CONTENT=0`,
  those fields must instead be absent or empty.

The Activity table/detail does not render every producer field on every event.
Capture sanitized JSON from the authenticated `/api/admin/activity` response and
verify the release/client `version`, nonempty `policy_version` and
`bundle_version`, and `evidence_trust=client_reported_policy_verified` there for
each accepted event. Baseline and application-only events can legitimately have
no rule outcomes, so the UI can omit the rule-specific policy/trust block while
the API fields remain mandatory. The CSV export includes policy/trust and rule
outcomes but omits client and bundle versions; it cannot replace the JSON proof.

The compact real-product journey used by the release gate produces exactly 16
admin Activity records: four from the desktop and six from each of two extension
profiles. It includes a baseline, custom Monitor, custom Block, extension
application-only Block, and post-restart extension traffic. The 51-rule matrix
is additional coverage and will produce a larger evidence set.

Search a blocked Event ID, open its detail, and compare it with the reference ID
shown to the user. Confirm the source label, device, HTTP 403, application
evidence, exact custom or managed rule ID, and Block outcome. Export the
sanitized Activity evidence for the acceptance record.

Current usage schema v2 intentionally does not project a legacy role-name
marker into gateway Activity. The role decision can remain visible in local
Activity while structured managed/custom outcomes and signed policy identity
are reported centrally. Do not mistake the omitted role name for missing rule
telemetry, and do not accept missing managed/custom outcomes as this limitation.

## Restart, offline, update, and cleanup

Before cleanup, complete these stateful checks:

1. Restart the systemd user service. The desktop device ID, enrollment, policy,
   bundle, routing, and trust-ready state must survive.
2. Fully close and reopen both Chromium profiles. Their device IDs and signed
   bundle must survive; a custom Block must still block.
3. Disconnect the gateway after a verified sync, restart the client, and send a
   Block case. The authenticated last-known-good policy must enforce offline.
   Verify the exact signed-rule result in local Activity and prove the request
   did not reach the upstream. After reconnecting, generate a new online probe
   and verify current admin Activity; the desktop client does not promise a
   durable queue for a usage report that could not be sent while offline.
4. The exact v1.0.223 Ubuntu native lane upgraded from a qualification-only
   v1.0.18 `.deb` predecessor to the exact published v1.0.223 `.deb`. The
   predecessor was never published and must not be redistributed or described
   as a release artifact. The repository also has separate legacy-compatibility
   harnesses that wrap the checksum-pinned, published v1.0.16 raw predecessor;
   those wrappers are qualification-only, v1.0.16 was not published as a `.deb`
   or `.rpm`, and the current compatibility evidence is not exact-v1.0.223-package
   qualification. Run the applicable upgrade lane in a disposable VM, install
   the exact candidate package, and restart the user service. The device ID,
   enrollment, client configuration, signed last-known-good policy, and quota
   state must remain intact while the displayed version changes. The local
   RequestLog is an in-memory ring and is expected to clear on service restart;
   previously accepted admin Activity must remain. A notify-only Linux update
   check must select only a package present in the HTTPS release manifest for the
   exact OS and architecture; v1.0.223 checks structure and exact artifact
   membership, not a separate cryptographic signature on that JSON document.

Remove the test in this order:

1. In each extension profile, unenroll/remove WCF-owned permissions and unload
   the disposable extension/profile state.
2. In the local dashboard, disable routing and trust. Confirm Chromium rejects
   the QA upstream certificate afterward.
3. As the enrolled user, run:

   ```sh
   wcf-client --remove
   wcf-client --uninstall-cleanup
   ```

4. Remove the package only after cleanup succeeds:

   ```sh
   sudo apt remove wcf-client
   # or:
   sudo dnf remove wcf-client
   ```

5. Confirm no WCF PAC, process proxy environment, CA anchor, Chromium/NSS
   certificate, systemd user unit, protected binary, package residue, or
   disposable browser profile remains. Pre-existing foreign settings and
   certificates must remain unchanged.
   Prove that preservation instead of inferring it. In separate refusal cases,
   a foreign PAC and a foreign process-proxy value must each make WCF refuse setup
   before any trust mutation, with that setting unchanged. In an otherwise clean
   successful setup/cleanup case, seed an unrelated foreign NSS certificate;
   WCF must coexist with it and preserve its identity after removing only its own
   certificate. Treat a foreign certificate occupying WCF's intended nickname as
   a separate collision/rollback case, not as the unrelated-sentinel case.
6. Restore the portal application, rule, role, routing, exclusion, fail-safe,
   and update-preview settings, then archive the run-specific custom rules.

## Evidence handoff and failure rule

The QA handoff must include the acceptance record, release checksums, OS/browser
inventory, sanitized device IDs, policy and bundle versions for every phase, the
native 51-by-3 managed-rule result, the separate real-admin-product result,
custom-rule results, sanitized Activity JSON plus any CSV export, upstream hit
counts, restart/offline/upgrade results, cleanup proof, and screenshots of the
Devices, Rules, and Activity views. Redact all credentials and content. Do not
merge the smoke-gateway corpus sheet and real-portal events into one claimed
matrix.

Record wrapper/setup mistakes separately from product failures. Preserve the
first failing product evidence and do not rerun until the test owner explains
why a rerun is valid. A rerun passes the release only when it starts from a
proved pristine clone and uses the same exact release artifacts.

Repository automation provides complementary supporting coverage:

- [`linux-installed-product-journey.sh`](../scripts/qa/linux-installed-product-journey.sh)
  creates a real account and organization, creates two active custom rules
  through the UI, installs/enrolls the client, drives two direct-isolated
  extension profiles, and verifies exactly 16 admin Activity events on the
  Ubuntu lane. It is destructive and disposable-VM-only.
- [`linux-client-smoke.sh`](../scripts/qa/linux-client-smoke.sh) covers the
  Ubuntu/GNOME `.deb` lane, including the 51 managed and six fixture custom-rule
  cases against the isolated smoke gateway.
- [`linux-client-fedora-smoke.sh`](../scripts/qa/linux-client-fedora-smoke.sh)
  covers the Fedora/KDE `.rpm` lane against the same controlled contract.

Together these runs do not prove that the expanded six portal-created rules or
all 51 managed cases were driven three times through the real admin deployment.
The automation output is supporting evidence, not permission to skip or overstate
the admin-portal review described above.
