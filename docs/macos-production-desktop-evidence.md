# macOS production desktop evidence import

`scripts/qa/macos-production-desktop-evidence.py` is the fail-closed bridge
between private production captures and the sanitized macOS release evidence.
It does not enroll a device, enter a production credential, or make traffic.
The operator performs those steps manually, retains the raw captures in the
restricted QA workspace, and runs this importer from the exact clean candidate
commit.

The import is mandatory for a full-parity production qualification. A drafted
`cases.json` is not evidence by itself.

## Private capture directory

Use an operator-owned directory with mode `0700`. It must contain exactly these
five operator-owned regular files with mode `0600` (or stricter):

| File | Private evidence |
| --- | --- |
| `draft-cases.json` | Draft privacy-safe case matrix produced by the production QA run |
| `local-activity.json` | Complete native-client Activity rows for the candidate request IDs |
| `admin-activity-pages.json` | Complete, contiguous admin Activity pagination for the same IDs |
| `signed-bundles.json` | Exact base64url-encoded raw policy-bundle response wires, production JWKS, and OpenAI safety route probes |
| `upstream-hits.json` | Complete bounded query from the org-controlled deterministic upstream |

The importer opens every path component with no-symlink directory descriptors,
checks ownership and inode identity before and after reads, rejects missing or
extra files, and never copies the raw captures into release evidence.

### Exact signed bundle wires

`signed-bundles.json` uses this root contract:

```json
{
  "schema_version": 1,
  "capture_type": "macos_production_signed_bundles_v1",
  "tenant_id": "private tenant ID",
  "device_id": "private enrolled device ID",
  "jwks": {"keys": []},
  "bundle_wires": ["base64url-without-padding of the exact response bytes"],
  "route_oracle": []
}
```

Do not parse and re-serialize a bundle before capture. The shipping client’s
`pb_` version algorithm preserves top-level field order, compacts each exact
raw value, replaces `bundle_version` with an empty string, and omits
`evidence_proof`. The pinned Go verifier repeats that algorithm over each raw
wire, rejects duplicate fields or a content/version mismatch, verifies the
Ed25519 proof against the captured JWKS and exact tenant/device/`pb` tuple, and
only then returns the known fields used for correlation. Authenticated unknown
top-level fields remain forward-compatible, matching the shipping client.
For every captured identity, the importer also requires the verified
managed/custom rule ID, version, configured action, and effective action
inventory to equal the complete qualified desktop rule inventory; the receipt
binds that inventory digest without exporting rule conditions.

The all-plus-exclusions bundle must contain signed host exclusions for
`openai.com`, `chatgpt.com`, `oaistatic.com`, and `oaiusercontent.com`. Exact
root/subdomain probes must resolve `DIRECT`, while host-boundary near misses
must resolve `PROXY`. Only those four public host exclusions enter sanitized
evidence; the complete customer exclusion set remains private and is bound by
wire and capture digests.

### Controlled-upstream capture

`upstream-hits.json` has the exact root fields below:

```json
{
  "schema_version": 1,
  "capture_type": "macos_production_upstream_hits_v1",
  "tenant_id": "private tenant ID",
  "device_id": "private enrolled device ID",
  "query_id": "canonical UUID",
  "window_start": "2026-07-21T18:00:00Z",
  "window_end": "2026-07-21T18:10:00Z",
  "candidate_request_ids": ["canonical UUID"],
  "hits": [
    {
      "request_id": "canonical UUID",
      "timestamp": "2026-07-21T18:05:00Z",
      "destination_sha256": "64 lowercase hex characters"
    }
  ],
  "query_complete": true
}
```

The window must be positive and no longer than two hours. Every hit must fall
inside `[window_start, window_end)`, use an exact candidate ID, and match the
reviewed destination digest for that case. The importer derives the oracle from
case semantics rather than trusting drafted hit counters: blocked rule and
application probes must be absent; every allowed, control, proxied, and DIRECT
probe must arrive exactly once. Missing, duplicate, extra, stale, foreign-
destination, truncated, or incomplete captures fail qualification.

The reviewed non-routing destination digest is SHA-256 of
`macos-production-controlled-upstream-v1`. Routing probes use the exact
destination digest recorded in their reviewed case.

## Run the importer

The two output parents must already exist, be operator-owned real directories,
and have mode `0700`. Outputs are created exclusively with mode `0600`.

```sh
python3 scripts/qa/macos-production-desktop-evidence.py \
  --capture-dir /absolute/private/path/macos-production-captures \
  --payload-output /absolute/sanitized/path/cases.json \
  --receipt-output /absolute/sanitized/path/desktop-activity-import.json
```

The importer requires:

- `draft-cases.json.source_commit` to equal the current 40-character Git HEAD;
- the importer, verifier, `go.mod`, and verifier dependency files to be exact,
  tracked, clean files from that commit;
- a canonical, non-group/world-writable Go executable owned by root or the
  operator;
- `GOENV=off`, `GOWORK=off`, `GOFLAGS=-mod=readonly`, and exact toolchain
  `go1.25.12`.

The receipt binds the sanitized payload digest, all five raw capture digests,
JWKS digest, canonical bundle-wire digests, exact Activity and upstream
corpora, query/window completeness, tool/source identities, and all verification
flags. The production manifest binds that receipt and the material raw/query
digests; the detached production attestation binds the manifest and receipt.

Neither output contains tenant/device plaintext, prompts, responses,
credentials, raw Activity, raw bundle wires, customer-private exclusions, raw
upstream hits, or timestamps. Keep the five raw inputs in the restricted QA
evidence store under the applicable retention policy.

## QA negative checks

Before release, run:

```sh
env GOENV=off GOWORK=off GOTOOLCHAIN=go1.25.12 GOFLAGS=-mod=readonly \
  go test ./cmd/evidence-proof-verifier
python3 -m unittest scripts.qa.test_macos_production_desktop_evidence
python3 -m unittest deployments.macos.test_aggregate_qualification
```

The tests cover exact Ed25519 tuple binding, raw-wire order/content/unknown-field
authentication, exclusions and rule/application tampering, local/admin
correlation, pagination, upstream hit/no-hit behavior, capture/output path races,
privacy, receipt forgery, and all signed-layer digest bindings.
