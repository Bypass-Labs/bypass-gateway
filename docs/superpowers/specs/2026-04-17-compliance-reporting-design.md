# Compliance Reporting & Audit Dashboard — Design Spec

*Date: 2026-04-17*
*Status: Draft*

---

## Overview

Ship a compliance reporting system that gives CISOs a daily dashboard, auditors a quarterly report, and compliance officers a GDPR erasure capability. The system persists every request decision as a hash-chained audit record, maps controls to seven compliance frameworks, generates PDF/JSON/OSCAL reports, and embeds a live dashboard in both the production daemon and the sales demo.

## Target Personas

1. **CISO / Security Lead** — daily dashboard, real-time feed, weekly/monthly analytics
2. **External Auditor** — quarterly compliance reports with control mappings and evidence
3. **Compliance Officer** — GDPR erasure, data governance proof, framework coverage

## Decisions Log

| Decision | Choice | Rationale |
|---|---|---|
| Ships where | Production daemon + demo showcase | Audit engine is product infrastructure, demo shows it off |
| Personas | All three (CISO, auditor, compliance officer) | Half a product serves no one |
| Frameworks | All seven from day one | Mapping files are data; engine is the same regardless |
| Output formats | PDF + JSON + OSCAL | PDF for humans, JSON for machines, OSCAL for federal/GRC |
| Dashboard scope | Real-time + historical | CISO needs live, auditor needs historical, same data |
| Demo showcase | Seeded 30-day history + live accumulation | Empty dashboards kill demos |
| Audit persistence | PostgreSQL + hash chains + daily Merkle roots | Provable tamper evidence without HSM/WORM complexity |
| GDPR erasure | Full endpoint with proof-of-erasure certificate | Strongest differentiator against competitors |
| PDF generation | Go-native + embedded SVG charts | Preserves single-binary deployment model |
| Architecture | Layered (audit engine / reporting library / dashboard) | Clean separation of hot path vs. report generation |

---

## Architecture

Three layers, all in the same repo:

```
┌─────────────────────────────────────────────────────┐
│                    Dashboard UI                      │
│            web/dashboard/ (go:embed)                 │
│     Live Feed │ Analytics │ Compliance │ GDPR        │
└───────┬─────────────────────────────────┬───────────┘
        │ HTTP/SSE                        │
┌───────▼─────────────────────────────────▼───────────┐
│              Dashboard API Layer                     │
│           internal/dashboard/                        │
│  /api/dashboard/feed, /stats, /decisions,            │
│  /charts, /compliance, /report, /gdpr                │
└───────┬─────────────────────────────────┬───────────┘
        │                                 │
┌───────▼───────────┐  ┌─────────────────▼───────────┐
│  Compliance        │  │     Audit Persistence       │
│  Reporting Library │  │     Layer                    │
│  internal/         │  │     internal/audit/          │
│  compliance/       │  │                              │
│                    │  │  Writer (batch, async)       │
│  Framework maps    │  │  Hash chain (per-tenant/day) │
│  Report generator  │  │  Merkle roots (daily)        │
│  PDF/JSON/OSCAL    │  │  Chain verifier              │
│  renderers         │  │  Salt management             │
│                    │  │  GDPR erasure                │
└───────┬───────────┘  └──────────┬───────────────────┘
        │ reads                    │ writes
        └──────────┐  ┌───────────┘
                   ▼  ▼
            ┌──────────────┐
            │  PostgreSQL   │
            │              │
            │ audit_records │
            │ merkle_roots  │
            │ tenant_salts  │
            │ gdpr_certs    │
            └──────────────┘
```

**Key constraints:**
- The audit write path is non-blocking relative to the HTTP response. The proxy sends the response to the client first, then writes the audit record asynchronously. The writer batches inserts (flush every 100ms or 100 records).
- The production daemon (`cmd/aifw`) serves the dashboard API endpoints at `/api/dashboard/*` and optionally embeds the dashboard HTML via `go:embed`. The demo (`cmd/aifw-demo`) always serves the full dashboard UI as a tab. In production, the dashboard HTML can also be served by a separate web server or CDN if preferred — the API is the contract.

---

## Layer 1: Audit Persistence (`internal/audit/`)

### Audit Record Schema

PostgreSQL table `audit_records`, partitioned by `(tenant, day)`:

| Field | Type | Source |
|---|---|---|
| `id` | UUID v7 (time-sortable) | Generated |
| `ts` | timestamptz (nanosecond) | Request start |
| `tenant` | text | Identity |
| `identity_hmac` | bytea | `HMAC-SHA256(tenant_salt, sub)` |
| `auth_method` | text | oidc/header/api_key/anonymous |
| `source_ip_hmac` | bytea | HMAC'd — never plaintext |
| `session_id` | text | Multi-turn correlation |
| `role` | text | Evaluated role |
| `policy_version` | text | Hash of policy at decision time |
| `catalog_version` | text | Hash of catalog at decision time |
| `model` | text | Requested LLM model |
| `tools_requested` | text[] | Tool names from request |
| `tools_stripped` | text[] | Tools removed by policy |
| `tool_calls_emitted` | jsonb | `[{name, arg_hash, verdict, reason}]` |
| `detection_verdict` | text | allow/block |
| `detection_rules_matched` | text[] | Which rules fired |
| `verdict` | text | allow/block/redact/allow_restricted |
| `verdict_source` | text | rule/policy/tool_auth/detection |
| `verdict_reason_code` | text | Constrained vocabulary |
| `latency_ms` | integer | Gateway overhead |
| `prev_hash` | bytea | Previous record in tenant/day chain |
| `this_hash` | bytea | SHA-256 of this record |

**Indices:**
- `(tenant, ts)` — primary query path
- `(tenant, verdict)` — filter by outcome
- `(tenant, role)` — per-role analytics
- `(tenant, verdict_reason_code)` — reason breakdown

### Hash Chain

Each record: `this_hash = SHA-256(prev_hash || canonical_json(record_fields))`

Chain is per-tenant, per-day. First record of a new day links to the last record of the previous day (cross-day continuity).

### Daily Merkle Roots

Table `audit_merkle_roots`:

| Field | Type |
|---|---|
| `tenant` | text |
| `day` | date |
| `root_hash` | bytea |
| `record_count` | integer |
| `first_record_id` | uuid |
| `last_record_id` | uuid |
| `computed_at` | timestamptz |

Computed by a background goroutine at the end of each day (or on demand via CLI).

### Writer

`audit.Writer` struct:
- Receives records via channel (non-blocking send from request handler)
- Batches inserts (100ms or 100 records, configurable)
- Computes hash chain in-order (single goroutine, no concurrency on chain computation)
- On flush: single `INSERT INTO audit_records VALUES (...), (...), ...` with all hashes pre-computed
- On shutdown: flush remaining buffer, log count

### Chain Verifier

`audit.Verifier.VerifyChain(ctx, tenant, from, to)`:
- Walks records in order
- Recomputes each `this_hash` and compares
- Verifies Merkle roots match recomputed roots
- Returns `VerifyResult{OK bool, BrokenAt *uuid, Expected, Got []byte}`

### Tenant Salt Management

Table `tenant_salts`:

| Field | Type |
|---|---|
| `tenant` | text (PK) |
| `salt` | bytea (32 bytes, crypto/rand) |
| `created_at` | timestamptz |

Created on first request from a tenant. Used by the audit writer to HMAC identities.

---

## Layer 2: Compliance Reporting Library (`internal/compliance/`)

### Framework Mappings

YAML files in `internal/compliance/mapping/`:

```yaml
framework: soc2
version: "2024"
controls:
  - id: CC6.1
    title: "Logical access security"
    description: "The entity implements logical access security software..."
    satisfied_by:
      - capability: rbac_enforcement
        evidence_query: "verdict_source = 'policy'"
        evidence_label: "Policy decisions enforcing role-based access"
      - capability: identity_verification
        evidence_query: "auth_method IS NOT NULL"
        evidence_label: "All requests authenticated"
    status: satisfied
```

Seven files: `soc2.yaml`, `iso27001.yaml`, `hipaa.yaml`, `gdpr.yaml`, `pcidss.yaml`, `euaiact.yaml`, `uae_ia.yaml`.

**Note:** `evidence_query` values are **filter predicates interpreted by Go code** (not raw SQL). The reporter translates them into parameterized SQL queries internally. This prevents SQL injection from mapping files.

### Report Generator

`compliance.Reporter.Generate(ctx, ReportRequest) (*Report, error)`

```go
type ReportRequest struct {
    Tenant     string
    Frameworks []string    // ["soc2", "iso27001"]
    From       time.Time
    To         time.Time
}

type Report struct {
    Tenant          string
    Frameworks      []FrameworkReport
    Stats           AuditStats
    ChainIntegrity  ChainVerifyResult
    GeneratedAt     time.Time
    GatewayVersion  string
}

type FrameworkReport struct {
    Framework   string
    Version     string
    Controls    []ControlResult
    Summary     FrameworkSummary  // counts: satisfied, partial, planned
}

type ControlResult struct {
    ID            string
    Title         string
    Description   string
    Status        string   // satisfied, partial, planned
    EvidenceCount int
    EvidenceSample []AuditRecordSummary  // up to 5 sample records
}

type AuditStats struct {
    TotalRequests     int
    AllowCount        int
    BlockCount        int
    RestrictedCount   int
    UniqueIdentities  int
    TopBlockReasons   []ReasonCount
    TopRoles          []RoleCount
    AttackAttempts    int
    ByDay             []DayStats
}
```

### Renderers

**PDFRenderer** — Go-native using `jung-kurt/gofpdf` (or `johnfercher/maroto` — decision at implementation based on chart support):
1. Cover page with tenant branding placeholder, framework names, date range
2. Executive summary with key metrics
3. Control mapping table with status badges
4. Charts rendered as SVG, embedded in PDF:
   - Verdicts over time (stacked area)
   - Blocks by reason code (horizontal bar)
   - Requests by role (bar)
   - Tool authorization heatmap (role × tool)
   - Detection matches by category (pie)
5. Hash chain integrity section
6. GDPR section (if applicable)
7. Appendix: policy/catalog version history

**JSONRenderer** — direct JSON marshal of the `Report` struct. Schema documented.

**OSCALRenderer** — NIST SP 800-53 Assessment Results format. Maps each `ControlResult` to an OSCAL `finding` with `observation` references pointing to evidence queries.

### CLI

```bash
# Generate a compliance report
aifw-admin report generate \
  --tenant acme \
  --framework soc2,iso27001 \
  --from 2026-01-01 --to 2026-03-31 \
  --format pdf \
  --output /tmp/acme-q1-soc2.pdf

# Verify hash chain integrity
aifw-admin report verify-chain \
  --tenant acme \
  --from 2026-01-01 --to 2026-03-31

# Generate GDPR erasure certificate
aifw-admin gdpr erase \
  --tenant acme \
  --reason "Data subject request ref DSR-2026-0042"
```

---

## Layer 3: Dashboard (`internal/dashboard/` + `web/dashboard/`)

### Frontend

Vanilla HTML/CSS/JS, `go:embed` into the binary. Dark SaaS design matching existing demo aesthetic.

**Three views accessible via tabs:**

**Live Feed:**
- SSE connection to `/api/dashboard/feed`
- Table rows: timestamp, identity hash (truncated), role, verdict (color badge), reason, model, tools, latency
- Filters: verdict, role, reason code, time window
- Auto-scroll with pause on user scroll

**Analytics:**
- Date range picker with presets (today, 7d, 30d, 90d, custom)
- Metric cards: total requests, block rate %, unique identities, attack attempts
- SVG charts (rendered client-side from JSON data):
  - Verdicts over time (stacked area)
  - Block reasons (horizontal bar)
  - Requests by role (bar)
  - Tool authorization heatmap
  - Detection categories (pie)
- Click any chart segment → filtered decision list

**Compliance:**
- Framework selector (all seven, multi-select)
- Control list with status badges and evidence counts
- Expandable evidence samples per control
- "Generate Report" button → format selector (PDF/JSON/OSCAL) → download
- Chain integrity status: green/red per day with tooltip showing Merkle root
- GDPR panel: "Erase Tenant Data" button → confirmation dialog → triggers erasure → shows certificate

### Dashboard API

All endpoints prefixed with `/api/dashboard/`:

| Method | Path | Response |
|---|---|---|
| GET | `/feed` | SSE stream of `AuditRecord` events |
| GET | `/stats?tenant=&from=&to=` | `AuditStats` JSON |
| GET | `/decisions?tenant=&from=&to=&verdict=&role=&page=&size=` | Paginated `[]AuditRecordSummary` |
| GET | `/charts/:type?tenant=&from=&to=` | Chart data JSON (type: verdicts, reasons, roles, tools, detection) |
| GET | `/compliance/:framework?tenant=&from=&to=` | `FrameworkReport` JSON |
| POST | `/report/generate` | `{tenant, frameworks[], from, to, format}` → starts generation, returns `{report_id}` |
| GET | `/report/download/:id` | Binary download (PDF/JSON/OSCAL) |
| GET | `/chain/status?tenant=&from=&to=` | `{days: [{day, ok, root_hash, record_count}]}` |
| POST | `/gdpr/erase` | `{tenant, reason}` → `{certificate}` |
| GET | `/gdpr/certificates?tenant=` | `[]ErasureCertificate` |

---

## Layer 4: GDPR Erasure

### Flow

1. `POST /api/dashboard/gdpr/erase` with `{tenant, reason}`
2. Look up tenant salt from `tenant_salts`
3. Count audit records with any `identity_hmac` derived from this salt
4. Hard-delete the salt row
5. Generate certificate:

```go
type ErasureCertificate struct {
    ID                string    // UUID
    Tenant            string
    ErasedAt          time.Time
    Reason            string
    RecordsAffected   int       // count of records now unlinkable
    SaltDestroyed     bool      // always true
    CertificateHash   []byte    // SHA-256 of canonical certificate
    PreviousCertHash  []byte    // chain certificates too
}
```

6. Store certificate in `gdpr_erasure_certificates` table
7. Return certificate (JSON, downloadable as PDF)

After erasure, all `identity_hmac` values in audit records remain but are permanently unlinkable to any real identity. The audit chain integrity is preserved — no records deleted, just the key to read them destroyed.

---

## Layer 5: Demo Integration

### Seed Data

At boot, `aifw-demo` generates 30 days of synthetic audit history:

- **Volume:** ~500 decisions/day × 30 days = ~15,000 records
- **Distribution:** realistic across all 39 employees, 14 roles
- **Verdict mix:** ~85% allow, ~8% block (policy), ~4% block (detection), ~3% allow_restricted
- **Attack patterns:** 2-3 detection blocks per day, varied categories (prompt injection, jailbreak, obfuscation, indirect injection)
- **Tool usage:** realistic tool call patterns per role (support agents use ticket tools, devs use db/deploy tools, etc.)
- **Hash chains:** computed correctly for each day
- **Merkle roots:** pre-computed for all 30 days
- **Deterministic:** seeded PRNG so the same data generates on every boot (consistent demo experience)

### Live Accumulation

Every request through the demo pipeline (scripted or live mode) also writes to the audit table. Dashboard SSE feed picks it up in real-time.

### Demo Dashboard Tab

New tab in the demo web UI (alongside Chat and Admin):
- Full dashboard with all three views (feed, analytics, compliance)
- Pre-populated from seed data
- Updates live as sales engineer runs scenarios

---

## New Dependencies

| Dependency | Purpose | Justification |
|---|---|---|
| Go PDF library (TBD at implementation — evaluate `johnfercher/maroto` vs `jung-kurt/gofpdf`) | PDF report generation | Required for compliance reports; no Go stdlib alternative |
| `google/uuid` v1.6+ | UUID v7 generation (time-sortable audit record IDs) | Go stdlib has no UUID; google/uuid is the de facto standard, v1.6 added v7 support |

Two new dependencies. PDF library evaluated at implementation time based on SVG/chart embedding support.

---

## Migration Plan

New SQL migrations (continuing from current 0012):

- `0013_audit_records.sql` — `audit_records` table, partitioned by tenant+day, indices
- `0014_merkle_roots.sql` — `audit_merkle_roots` table
- `0015_tenant_salts.sql` — `tenant_salts` table
- `0016_gdpr_certificates.sql` — `gdpr_erasure_certificates` table

---

## Testing Strategy

### Unit Tests

| Package | Tests |
|---|---|
| `internal/audit` | Writer: correct hash chaining, batch flush, concurrent writes, shutdown flush. Verifier: detects tampered records, handles empty chains, cross-day continuity. Salt: create, lookup, destroy. |
| `internal/compliance` | Framework mapping YAML loading and validation (all 7). Report generator: correct control statuses from mock data. Each renderer produces valid output. |
| `internal/compliance/mapping` | Every YAML file loads, validates, has no duplicate control IDs, references only known capabilities. |
| `internal/dashboard` | Each API handler returns correct shape. SSE feed delivers events. Pagination works. Filter combinations work. |
| GDPR | Salt destruction. Certificate generation. Unlinkability proof (HMAC without salt is irreversible). Certificate chaining. |

### Integration Tests

| Test | What it proves |
|---|---|
| Full pipeline → audit → query → report | End-to-end: request produces audit record, queryable, appears in report |
| Chain integrity across restart | Writer recovers chain head after daemon restart |
| Dashboard SSE receives live events | Write audit record → SSE client receives it within 1s |
| Demo seed → verification | 30 days of seeded data passes chain verification |
| GDPR erasure → unlinkability | After salt destruction, cannot re-derive identity_hmac |
| Report generation all formats | PDF/JSON/OSCAL all generate without error for each framework |
| Concurrent writes | 100 goroutines writing simultaneously, chain remains valid |

### Adversarial Tests

| Test | What it proves |
|---|---|
| Tamper mid-chain record | Verifier detects break, reports exact record |
| Tamper Merkle root | Verifier detects mismatch |
| Link identity after erasure | Impossible without salt — test confirms |
| Malformed framework YAML | Rejected at load time with typed error |
| SQL injection in filter params | Parameterized queries prevent injection |

### Benchmarks

| Target | Threshold |
|---|---|
| Audit write latency (batched) | ≤ 1ms per record |
| Chain verification (15k records) | ≤ 5s |
| Report generation (90 days) | ≤ 10s |
| Dashboard stats query (30 days) | ≤ 200ms |
| Demo seed generation (15k records) | ≤ 3s |

---

## Files to Create/Modify

### New Files

| File | Purpose |
|---|---|
| `internal/audit/writer.go` | Async batch audit writer with hash chaining |
| `internal/audit/writer_test.go` | Writer unit tests |
| `internal/audit/verifier.go` | Chain verification |
| `internal/audit/verifier_test.go` | Verifier tests including adversarial |
| `internal/audit/record.go` | Record types, canonical JSON, hash computation |
| `internal/audit/record_test.go` | Record serialization and hash tests |
| `internal/audit/salt.go` | Tenant salt management |
| `internal/audit/salt_test.go` | Salt tests |
| `internal/audit/merkle.go` | Daily Merkle root computation |
| `internal/audit/merkle_test.go` | Merkle tests |
| `internal/compliance/reporter.go` | Report generator |
| `internal/compliance/reporter_test.go` | Reporter tests |
| `internal/compliance/renderer_pdf.go` | PDF renderer |
| `internal/compliance/renderer_pdf_test.go` | PDF tests |
| `internal/compliance/renderer_json.go` | JSON renderer |
| `internal/compliance/renderer_json_test.go` | JSON tests |
| `internal/compliance/renderer_oscal.go` | OSCAL renderer |
| `internal/compliance/renderer_oscal_test.go` | OSCAL tests |
| `internal/compliance/mapping/soc2.yaml` | SOC 2 control mapping |
| `internal/compliance/mapping/iso27001.yaml` | ISO 27001 control mapping |
| `internal/compliance/mapping/hipaa.yaml` | HIPAA control mapping |
| `internal/compliance/mapping/gdpr.yaml` | GDPR control mapping |
| `internal/compliance/mapping/pcidss.yaml` | PCI DSS control mapping |
| `internal/compliance/mapping/euaiact.yaml` | EU AI Act control mapping |
| `internal/compliance/mapping/uae_ia.yaml` | UAE IA control mapping |
| `internal/compliance/mapping/loader.go` | YAML mapping loader + validator |
| `internal/compliance/mapping/loader_test.go` | Mapping loader tests |
| `internal/dashboard/handler.go` | Dashboard HTTP handlers |
| `internal/dashboard/handler_test.go` | Handler tests |
| `internal/dashboard/feed.go` | SSE live feed |
| `internal/dashboard/feed_test.go` | Feed tests |
| `internal/dashboard/gdpr.go` | GDPR erasure handler |
| `internal/dashboard/gdpr_test.go` | GDPR handler tests |
| `web/dashboard/index.html` | Dashboard HTML |
| `web/dashboard/dashboard.js` | Dashboard JS |
| `web/dashboard/dashboard.css` | Dashboard CSS |
| `web/dashboard/charts.js` | SVG chart rendering |
| `internal/store/migrate/sql/0013_audit_records.sql` | Audit records migration |
| `internal/store/migrate/sql/0014_merkle_roots.sql` | Merkle roots migration |
| `internal/store/migrate/sql/0015_tenant_salts.sql` | Tenant salts migration |
| `internal/store/migrate/sql/0016_gdpr_certificates.sql` | GDPR certificates migration |
| `cmd/aifw-demo/audit_seed.go` | Demo audit data seeder |
| `cmd/aifw-demo/audit_seed_test.go` | Seeder tests |

### Modified Files

| File | Change |
|---|---|
| `internal/proxy/handler_chat.go` | After response sent, write audit record via `audit.Writer` |
| `cmd/aifw/main.go` | Wire audit writer, dashboard handlers |
| `cmd/aifw-demo/server.go` | Mount dashboard, wire audit writer, seed on boot |
| `cmd/aifw-demo/wiring.go` | Initialize audit writer + dashboard |
| `cmd/aifw-demo/webdemo/index.html` | Add "Dashboard" tab link |
| `cmd/aifw-admin/main.go` | Add `report` and `gdpr` subcommands |
| `internal/store/pgstore/pgstore.go` | Add audit record queries |
| `go.mod` | Add PDF library dependency |
| `Makefile` | Add dashboard build/embed targets |
| `README.md` | Document compliance reporting feature |

---

## Non-Goals for v1

- HSM signing of Merkle roots (v2 — depends on customer infrastructure)
- WORM tier integration (v2 — S3 Object Lock / Azure Immutable Blob / GCS Bucket Lock)
- RFC 3161 timestamping (v2)
- External anchoring / customer witness (v2)
- ClickHouse analytic mirror (v2)
- SIEM export CEF/Syslog (v2 — JSON stream via dashboard API is sufficient for v1)
- Per-subject salt for fine-grained GDPR erasure (v2)
- Alerting / webhook notifications (v2)
- Verbose mode audit (encrypted judge prompts under customer KMS) (v2)
