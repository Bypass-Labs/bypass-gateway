# macOS production Chrome-extension evidence

`scripts/qa/macos-production-extension-evidence.py` is the offline,
credential-free importer for the Chrome-extension part of macOS production
qualification. It does not enroll a device, call production, mutate policy, or
sign a release. An approved QA operator captures the production observations;
the importer verifies and correlates them, then emits a sanitized fragment, a
private mapping, and an import receipt.

The importer requires three independent evidence planes:

1. signed policy identity and exact outbound sensor/usage requests;
2. actual Google Chrome execution outcomes and a complete controlled-upstream
   query; and
3. complete durable-audit and Admin Activity query results.

Activity alone is not browser-execution proof. Extension telemetry is still
client reported, even when its policy identity and evidence proof verify. The
separate Chrome and controlled-upstream witnesses establish whether the
browser intercepted the request and whether the controlled destination saw
it.

## Private capture set

Create a new current-user-owned directory with mode `0700`. It must contain
exactly these eight regular, current-user-owned, single-link files, each with
no group/world permissions and a maximum size of 16 MiB:

- `run.json`
- `signed-bundles.json`
- `sensor-uploads.json`
- `usage-uploads.json`
- `browser-results.json`
- `upstream-hits.json`
- `audit-pages.json`
- `activity-pages.json`

Do not retain request headers, cookies, access/refresh tokens, passwords,
browser storage, prompts, responses, or client configuration. The production
App ID, raw tenant/device/profile IDs, case tokens, capture UUIDs, destination
descriptor, and evidence proofs are necessary private inputs. They must not be
copied into the sanitized release fragment.

Use a disposable approved QA Mac and two isolated Chrome profiles. Extension
qualification does not require changing the Mac system proxy and must not
route the operator's Codex, ChatGPT, or other operational OpenAI traffic.

### `run.json`

Use schema 1 and capture type `macos_production_extension_run_v1`. Record two
ordered profiles. Each profile has:

- one macOS UI/Developer-mode unpacked-extension installation observation and
  one successful post-restart observation for the same 32-character Chrome
  extension ID and version;
- its private enrolled extension device ID;
- the five ordered phases `initial`, `monitor`, `denylist`, `allowlist`, and
  `rule-controls`, each with strict `pv_*`, `sb_*`, and matching
  `pv_*.apps_*` identities;
- 121 ordered main receipts: baseline; 51 managed positive/near-miss pairs;
  seven custom positive/near-miss pairs; and the four application, role,
  data-classification, and exception controls; and
- nine ordered application/rule-control phase receipts.

Each receipt records a case observation UUID, case/taxonomy/rule metadata,
input SHA-256, policy phase, one or two exact sensor event UUIDs, the usage
request UUID only for an allowed case, ordered rule outcomes, and the exact
application decision oracle. Final action follows signed runtime precedence:
an application block wins; otherwise the first ordered rule outcome wins.

### `signed-bundles.json`

Use schema 1 and capture type `macos_sensor_signed_bundles_v1`. It contains the
candidate source commit, private App ID, successful `GET /api/org/jwks`
captures, and exactly ten successful `GET /v1/sensor/bundle?app_id=...`
captures in profile/phase order. JWKS must remain stable for the bounded run.

The isolated Go verifier checks every bundle cryptographically:

- the envelope key ID selects one Ed25519 `OKP`/`EdDSA` signing key from the
  captured JWKS;
- the standard-base64 `signed_payload` and 64-byte signature must be canonical,
  and the signature verifies over `SHA256(exact signed payload bytes)`;
- `version` and `bundle_version` are recomputed from the exact server seed
  (empty version fields, omitted evidence proof, retained top-level order and
  compact nested JSON);
- the inner raw-base64url Ed25519 proof verifies directly over ASCII
  `WCF_EVIDENCE_PROOF_V1`, followed by five big-endian-length-prefixed UTF-8
  values: tenant ID, device ID, `sb`, policy version, and bundle version; and
- App ID, profile/device, policy, application-policy, and proof identities
  agree with the run and every later sensor/usage request.

Every phase bundle must contain the exact same 51 managed and seven custom
rule identities/versions. The managed pack version must remain stable. Each
positive, near-miss, facet-control, and phase-control target must exist with
the exact signed kind, version, state, configured/effective actions, and
precedence required by that case. The disabled phase control must actually be
disabled in its signed bundle.

### `sensor-uploads.json`

Use schema 1 and capture type `macos_sensor_uploads_v1`. Each item is an exact
observed `POST /v1/sensor/events`, including profile/capture UUID, schema-2
request body, response status, and response body. Only status 200 with
`accepted == event count` and `rejected == 0` qualifies. All 384 planned event
UUIDs must occur exactly once.

Discovery events cannot claim signed policy. Every allow/block policy event
must carry the exact phase bundle identity and byte-for-byte evidence proof.
Any receipt claiming a rule outcome or application decision must contain
exactly one signed policy event.

### `usage-uploads.json`

Use schema 1 and capture type `macos_extension_usage_uploads_v1`. Capture
exactly 170 observed `POST /api/client/usage` transactions. Each wrapper binds
the profile and capture UUID; request path/method; exact current request JSON;
and exact response status/body. Unknown or credential-bearing fields fail.

The request must match the enrolled device, private App ID, extension source
and version, Chrome host/path/case, signed phase/proof, ordered rule outcomes,
application decision, and derived verdict. The response must be status 200,
`ok:true`, the same request UUID, and `audit_persisted:true`. A compatible
Activity row cannot substitute for a missing or different outbound usage
request.

### `browser-results.json`

Use schema 1 and capture type `macos_extension_browser_results_v1`. Record
exactly 260 ordered observations (two profiles times 121 main plus nine phase
cases). Each binds the run-case UUID, unique browser-observation UUID, unique
case token, input SHA-256, exact Chrome profile/extension identity, controlled
HTTPS host/path, and a bounded start/completion interval.

An allow must be an independently observed completed controlled response with
status 200. A block must be an independently observed extension interception
(`submission_intercepted` or `navigation_block_overlay`) with status 0. The
matching sensor and Activity timestamps and host/path must lie in the same
case window.

### `upstream-hits.json`

Use schema 1 and capture type `macos_extension_upstream_hits_v1`. This is a
complete query, not a hand-selected hit list. Record:

- a canonical query UUID and `query_complete:true`;
- a UTC query window no longer than two hours that contains every complete
  Chrome execution interval;
- one HTTPS destination descriptor (`destination_id`, canonical host, port
  443, `/wcf-extension-qa/` path prefix) plus the canonical descriptor
  SHA-256;
- exactly 260 ordered candidates binding profile, case UUID, browser UUID,
  token, and the derived hit oracle; and
- exactly 170 one-hit records for allows and no hit for each of the 90 blocks.

The externally approved destination SHA-256 is supplied separately on the
import command. It must equal the captured canonical descriptor hash and every
hit destination hash. A false completeness flag, truncated/swapped candidate
set, duplicate hit, out-of-window execution, foreign destination, missing
allow hit, or any blocked-case hit fails closed.

### `audit-pages.json` and `activity-pages.json`

`audit-pages.json` uses schema 1/capture type
`macos_sensor_audit_pages_v1`. Preserve every page of one stable bounded
`/api/dashboard/decisions` query. Pagination, totals, query snapshot, timestamps,
and IDs must be complete. Every outbound sensor event must have one exact
durable `sensor-jwt` record with its policy/catalog and rule IDs.

`activity-pages.json` uses schema 1/capture type
`macos_extension_activity_pages_v1`. Preserve every contiguous page of
`/api/admin/activity` for the exact tenant and `source=extension`. Snapshot
metadata and totals must remain stable. Each relevant row must bind the raw
device, extension version, signed identity, controlled host/path, time window,
and `evidence_trust=client_reported_policy_verified`. Allows correlate through
their usage UUID; blocks correlate through the block sensor UUID and must show
status 403. Prompt/response fields must be empty.

## Tool and source trust

Production import is permitted only from the exact claimed candidate commit.
The importer requires its own source, `cmd/sensor-evidence-verifier/main.go`,
`go.mod`, `go.sum`, and any declared verifier repository dependencies to be
tracked, clean, and byte-equal to `git show <commit>:<path>`. An untracked or
dirty importer/verifier is rejected.

The verifier is built from descriptor-read copies of those exact files in a
private staging directory. Source and binary reads use `O_NOFOLLOW`, descriptor
traversal, bounded reads, and `fstat` identity bookends. The canonical Go
bootstrap and exact Go executable must be regular executables owned by root or
the current operator and not group/world writable. The selected compiler must
report exactly `go1.25.12`; the isolated build uses `GOENV=off`, `GOWORK=off`,
`GOTOOLCHAIN=local`, `CGO_ENABLED=0`, `-mod=readonly`, `-trimpath`, and no module
proxy/checksum lookup.

## Generate and review

All three output paths must be new, absolute, distinct, outside the capture
directory, and under current-user-owned `0700` parents with no symlink path
component:

```sh
python3 scripts/qa/macos-production-extension-evidence.py \
  --capture-dir /private/path/run-capture \
  --output /private/path/review/extension-fragment.json \
  --private-map /private/path/review/extension-private-map.json \
  --import-receipt /private/path/review/macos-production-extension-import-receipt.json \
  --expected-source-commit 0123456789abcdef0123456789abcdef01234567 \
  --expected-upstream-destination-sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Outputs are created exclusively with mode `0600`; partial files created by
this invocation are removed on failure.

The sanitized fragment exports two profiles, 242 main cases, 18 phase cases,
170 usage events, 384 sensor events, 260 Chrome witnesses, 170 upstream hits,
`extension_independent_execution_verified:true`, and root receipt/execution
corpus hashes. Per-receipt `browser_execution_verified` and
`upstream_verified` booleans are retained. Per-case witness hashes are kept out
of the sanitized fragment to preserve the protected-secret size bound; exact
witnesses remain bound by `extension_execution_corpus_sha256`, the import
receipt, and the private map.

The private map retains raw observation/capture/usage/sensor/upstream IDs,
tokens, and controlled host/path associations. Keep it outside release
artifacts.

The import receipt contains hashes/counts for all eight exact raw files;
sanitized fragment and private map; tenant/App ID/JWKS; ten signed identities;
51 managed/seven custom inventory and managed pack; 170 usage uploads; 260
browser witnesses; the complete 260-candidate upstream query, 170 one-hit and
90 zero-hit results, and approved destination; root extension receipt and
execution corpora; and the exact source, dependency, built verifier, Go
bootstrap/executable/environment, version, GOOS, and GOARCH identities. The
release aggregator must verify all receipt fields and require the extension
JWKS digest to equal the desktop evidence JWKS digest.

Run local fixture and adversarial coverage with:

```sh
GOTOOLCHAIN=go1.25.12 GOENV=off GOWORK=off \
  go test ./cmd/sensor-evidence-verifier
python3 -m unittest scripts.qa.test_macos_production_extension_evidence -v
```

Local fixtures use an obvious deterministic test-only Ed25519 key and cannot
be promoted to release evidence. Production enrollment, policy mutation and
restoration, independent review, aggregate manifest/attestation construction,
signing, supported-host/lab-matrix coverage, and cleanup remain explicit QA
and release gates.
