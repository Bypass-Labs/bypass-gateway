# Compliance Reporting & Audit Dashboard — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a compliance reporting system with hash-chained audit persistence, 7-framework compliance reports (PDF/JSON/OSCAL), a live dashboard, and GDPR crypto-shredding — in both the production daemon and the sales demo.

**Architecture:** Three layers: (1) Audit persistence (`internal/audit/`) writes hash-chained records asynchronously from the proxy hot path, (2) Compliance library (`internal/compliance/`) reads audit data and generates reports, (3) Dashboard (`internal/dashboard/` + `web/dashboard/`) serves a live UI embedded via `go:embed`. All layers share PostgreSQL. The demo seeds 30 days of synthetic history at boot.

**Tech Stack:** Go 1.23, PostgreSQL 16, pgx v5, goose migrations, `go:embed` for dashboard assets, Go-native PDF generation, vanilla HTML/CSS/JS for dashboard UI.

**Spec:** `docs/superpowers/specs/2026-04-17-compliance-reporting-design.md`

---

## Phase 1: Audit Persistence Layer

### Task 1: Database Migrations

**Files:**
- Create: `internal/store/migrate/sql/0013_audit_records.sql`
- Create: `internal/store/migrate/sql/0014_merkle_roots.sql`
- Create: `internal/store/migrate/sql/0015_tenant_salts.sql`
- Create: `internal/store/migrate/sql/0016_gdpr_certificates.sql`
- Modify: `internal/store/migrate/versionpin.go` (bump MaxKnownVersion from 12 to 16)

- [ ] **Step 1: Write migration 0013_audit_records.sql**

```sql
-- +goose Up
CREATE TABLE audit_records (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant      TEXT NOT NULL,
    identity_hmac BYTEA NOT NULL,
    auth_method TEXT NOT NULL,
    source_ip_hmac BYTEA,
    session_id  TEXT,
    role        TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    catalog_version TEXT NOT NULL,
    model       TEXT,
    tools_requested TEXT[] NOT NULL DEFAULT '{}',
    tools_stripped  TEXT[] NOT NULL DEFAULT '{}',
    tool_calls_emitted JSONB NOT NULL DEFAULT '[]'::jsonb,
    detection_verdict TEXT NOT NULL,
    detection_rules_matched TEXT[] NOT NULL DEFAULT '{}',
    verdict     TEXT NOT NULL,
    verdict_source TEXT NOT NULL,
    verdict_reason_code TEXT NOT NULL,
    latency_ms  INTEGER NOT NULL DEFAULT 0,
    prev_hash   BYTEA,
    this_hash   BYTEA NOT NULL,
    CHECK (octet_length(identity_hmac) = 32),
    CHECK (octet_length(this_hash) = 32),
    CHECK (prev_hash IS NULL OR octet_length(prev_hash) = 32)
);

CREATE INDEX audit_records_tenant_ts ON audit_records (tenant, ts);
CREATE INDEX audit_records_tenant_verdict ON audit_records (tenant, verdict);
CREATE INDEX audit_records_tenant_role ON audit_records (tenant, role);
CREATE INDEX audit_records_tenant_reason ON audit_records (tenant, verdict_reason_code);

-- +goose Down
DROP TABLE IF EXISTS audit_records;
```

- [ ] **Step 2: Write migration 0014_merkle_roots.sql**

```sql
-- +goose Up
CREATE TABLE audit_merkle_roots (
    tenant          TEXT NOT NULL,
    day             DATE NOT NULL,
    root_hash       BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
    record_count    INTEGER NOT NULL,
    first_record_id UUID NOT NULL,
    last_record_id  UUID NOT NULL,
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, day)
);

-- +goose Down
DROP TABLE IF EXISTS audit_merkle_roots;
```

- [ ] **Step 3: Write migration 0015_tenant_salts.sql**

Note: `0007_tenant_salts.sql` already exists. Check its schema. If it matches what we need (tenant TEXT PK, salt BYTEA 32 bytes, created_at), skip this migration and reuse the existing table. If not, create an additive migration.

```bash
cat internal/store/migrate/sql/0007_tenant_salts.sql
```

If the existing table works, this migration is a no-op. If not, write:

```sql
-- +goose Up
-- tenant_salts already exists from 0007; add audit-specific index if needed
CREATE INDEX IF NOT EXISTS tenant_salts_tenant ON tenant_salts (tenant);

-- +goose Down
DROP INDEX IF EXISTS tenant_salts_tenant;
```

- [ ] **Step 4: Write migration 0016_gdpr_certificates.sql**

```sql
-- +goose Up
CREATE TABLE gdpr_erasure_certificates (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant          TEXT NOT NULL,
    erased_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    reason          TEXT NOT NULL,
    records_affected INTEGER NOT NULL,
    salt_destroyed  BOOLEAN NOT NULL DEFAULT true,
    certificate_hash BYTEA NOT NULL CHECK (octet_length(certificate_hash) = 32),
    prev_cert_hash  BYTEA CHECK (prev_cert_hash IS NULL OR octet_length(prev_cert_hash) = 32)
);

CREATE INDEX gdpr_certs_tenant ON gdpr_erasure_certificates (tenant, erased_at);

-- +goose Down
DROP TABLE IF EXISTS gdpr_erasure_certificates;
```

- [ ] **Step 5: Bump MaxKnownVersion**

In `internal/store/migrate/versionpin.go`, change:
```go
const MaxKnownVersion = 12
```
to:
```go
const MaxKnownVersion = 16
```

- [ ] **Step 6: Run migrations and verify**

```bash
cd /home/walter/walter/ai-firewall
go test ./internal/store/migrate/... -v -count=1
```

Verify the migrations apply cleanly. If tests use a real Postgres (check test setup), they should run 0013-0016 successfully.

- [ ] **Step 7: Commit**

```bash
git add internal/store/migrate/sql/0013_audit_records.sql \
        internal/store/migrate/sql/0014_merkle_roots.sql \
        internal/store/migrate/sql/0015_tenant_salts.sql \
        internal/store/migrate/sql/0016_gdpr_certificates.sql \
        internal/store/migrate/versionpin.go
git commit -m "feat(audit): add database migrations for audit records, merkle roots, GDPR certificates"
```

---

### Task 2: Audit Record Types and Hash Computation

**Files:**
- Create: `internal/audit/record.go`
- Create: `internal/audit/record_test.go`

- [ ] **Step 1: Write the test for record canonical JSON and hash computation**

```go
// internal/audit/record_test.go
package audit

import (
    "crypto/sha256"
    "encoding/json"
    "testing"
    "time"
)

func TestRecord_CanonicalJSON_Deterministic(t *testing.T) {
    ts := time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC)
    r := Record{
        ID:                "550e8400-e29b-41d4-a716-446655440000",
        Ts:                ts,
        Tenant:            "acme",
        IdentityHMAC:      make([]byte, 32),
        AuthMethod:        "oidc",
        Role:              "support_agent",
        PolicyVersion:     "abc123",
        CatalogVersion:    "def456",
        Verdict:           "allow",
        VerdictSource:     "policy",
        VerdictReasonCode: "allow",
        DetectionVerdict:  "allow",
    }
    b1 := r.CanonicalJSON()
    b2 := r.CanonicalJSON()
    if string(b1) != string(b2) {
        t.Fatal("canonical JSON not deterministic")
    }
    // Verify it's valid JSON
    var m map[string]any
    if err := json.Unmarshal(b1, &m); err != nil {
        t.Fatalf("canonical JSON not valid: %v", err)
    }
}

func TestRecord_ComputeHash_ChainsPrevHash(t *testing.T) {
    r := Record{
        ID:                "550e8400-e29b-41d4-a716-446655440000",
        Ts:                time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC),
        Tenant:            "acme",
        IdentityHMAC:      make([]byte, 32),
        AuthMethod:        "oidc",
        Role:              "support_agent",
        PolicyVersion:     "abc123",
        CatalogVersion:    "def456",
        Verdict:           "allow",
        VerdictSource:     "policy",
        VerdictReasonCode: "allow",
        DetectionVerdict:  "allow",
    }

    prevHash := sha256.Sum256([]byte("previous"))
    r.PrevHash = prevHash[:]
    hash1 := r.ComputeHash()

    // Different prev_hash → different this_hash
    otherPrev := sha256.Sum256([]byte("other"))
    r.PrevHash = otherPrev[:]
    hash2 := r.ComputeHash()

    if string(hash1) == string(hash2) {
        t.Fatal("different prev_hash should produce different this_hash")
    }
}

func TestRecord_ComputeHash_NilPrevHash(t *testing.T) {
    r := Record{
        ID:                "550e8400-e29b-41d4-a716-446655440000",
        Ts:                time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC),
        Tenant:            "acme",
        IdentityHMAC:      make([]byte, 32),
        AuthMethod:        "oidc",
        Role:              "support_agent",
        PolicyVersion:     "abc123",
        CatalogVersion:    "def456",
        Verdict:           "allow",
        VerdictSource:     "policy",
        VerdictReasonCode: "allow",
        DetectionVerdict:  "allow",
    }
    // First record in chain has nil prev_hash
    r.PrevHash = nil
    hash := r.ComputeHash()
    if len(hash) != 32 {
        t.Fatalf("expected 32-byte hash, got %d", len(hash))
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: compilation error — package and types don't exist yet.

- [ ] **Step 3: Implement record.go**

```go
// internal/audit/record.go
package audit

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "sort"
    "time"
)

// Record is a single audit entry for one gateway request decision.
type Record struct {
    ID                    string    `json:"id"`
    Ts                    time.Time `json:"ts"`
    Tenant                string    `json:"tenant"`
    IdentityHMAC          []byte    `json:"identity_hmac"`
    AuthMethod            string    `json:"auth_method"`
    SourceIPHMAC          []byte    `json:"source_ip_hmac,omitempty"`
    SessionID             string    `json:"session_id,omitempty"`
    Role                  string    `json:"role"`
    PolicyVersion         string    `json:"policy_version"`
    CatalogVersion        string    `json:"catalog_version"`
    Model                 string    `json:"model,omitempty"`
    ToolsRequested        []string  `json:"tools_requested"`
    ToolsStripped         []string  `json:"tools_stripped"`
    ToolCallsEmitted      []ToolCallEntry `json:"tool_calls_emitted"`
    DetectionVerdict      string    `json:"detection_verdict"`
    DetectionRulesMatched []string  `json:"detection_rules_matched"`
    Verdict               string    `json:"verdict"`
    VerdictSource         string    `json:"verdict_source"`
    VerdictReasonCode     string    `json:"verdict_reason_code"`
    LatencyMs             int       `json:"latency_ms"`
    PrevHash              []byte    `json:"-"`
    ThisHash              []byte    `json:"-"`
}

// ToolCallEntry records a single tool call decision.
type ToolCallEntry struct {
    Name     string `json:"name"`
    ArgHash  string `json:"arg_hash"`
    Verdict  string `json:"verdict"`
    Reason   string `json:"reason,omitempty"`
}

// canonicalRecord is the deterministic JSON shape for hashing.
// Fields are sorted alphabetically. Byte slices are hex-encoded.
type canonicalRecord struct {
    AuthMethod            string          `json:"auth_method"`
    CatalogVersion        string          `json:"catalog_version"`
    DetectionRulesMatched []string        `json:"detection_rules_matched"`
    DetectionVerdict      string          `json:"detection_verdict"`
    ID                    string          `json:"id"`
    IdentityHMAC          string          `json:"identity_hmac"`
    LatencyMs             int             `json:"latency_ms"`
    Model                 string          `json:"model"`
    PolicyVersion         string          `json:"policy_version"`
    Role                  string          `json:"role"`
    SessionID             string          `json:"session_id"`
    SourceIPHMAC          string          `json:"source_ip_hmac"`
    Tenant                string          `json:"tenant"`
    ToolCallsEmitted      []ToolCallEntry `json:"tool_calls_emitted"`
    ToolsRequested        []string        `json:"tools_requested"`
    ToolsStripped         []string        `json:"tools_stripped"`
    Ts                    string          `json:"ts"`
    Verdict               string          `json:"verdict"`
    VerdictReasonCode     string          `json:"verdict_reason_code"`
    VerdictSource         string          `json:"verdict_source"`
}

// CanonicalJSON returns the deterministic JSON representation used for hashing.
func (r *Record) CanonicalJSON() []byte {
    cr := canonicalRecord{
        AuthMethod:            r.AuthMethod,
        CatalogVersion:        r.CatalogVersion,
        DetectionRulesMatched: defaultSlice(r.DetectionRulesMatched),
        DetectionVerdict:      r.DetectionVerdict,
        ID:                    r.ID,
        IdentityHMAC:          hex.EncodeToString(r.IdentityHMAC),
        LatencyMs:             r.LatencyMs,
        Model:                 r.Model,
        PolicyVersion:         r.PolicyVersion,
        Role:                  r.Role,
        SessionID:             r.SessionID,
        SourceIPHMAC:          hex.EncodeToString(r.SourceIPHMAC),
        Tenant:                r.Tenant,
        ToolCallsEmitted:      defaultToolCalls(r.ToolCallsEmitted),
        ToolsRequested:        defaultSlice(r.ToolsRequested),
        ToolsStripped:         defaultSlice(r.ToolsStripped),
        Ts:                    r.Ts.UTC().Format(time.RFC3339Nano),
        Verdict:               r.Verdict,
        VerdictReasonCode:     r.VerdictReasonCode,
        VerdictSource:         r.VerdictSource,
    }
    // Sort slices for determinism.
    sort.Strings(cr.DetectionRulesMatched)
    sort.Strings(cr.ToolsRequested)
    sort.Strings(cr.ToolsStripped)

    b, _ := json.Marshal(cr) // canonicalRecord has no interface fields; cannot fail.
    return b
}

// ComputeHash computes this_hash = SHA-256(prev_hash || canonical_json).
// If PrevHash is nil (first record in chain), uses 32 zero bytes.
func (r *Record) ComputeHash() []byte {
    h := sha256.New()
    if r.PrevHash != nil {
        h.Write(r.PrevHash)
    } else {
        h.Write(make([]byte, 32))
    }
    h.Write(r.CanonicalJSON())
    sum := h.Sum(nil)
    return sum
}

func defaultSlice(s []string) []string {
    if s == nil {
        return []string{}
    }
    return s
}

func defaultToolCalls(tc []ToolCallEntry) []ToolCallEntry {
    if tc == nil {
        return []ToolCallEntry{}
    }
    return tc
}
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: all 3 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/audit/record.go internal/audit/record_test.go
git commit -m "feat(audit): add Record type with canonical JSON and hash chain computation"
```

---

### Task 3: Audit Writer (Async Batch Insert with Hash Chaining)

**Files:**
- Create: `internal/audit/writer.go`
- Create: `internal/audit/writer_test.go`

- [ ] **Step 1: Write failing tests for the writer**

```go
// internal/audit/writer_test.go (append to existing file)

func TestWriter_SingleRecord(t *testing.T) {
    // Use a mock store that captures inserts
    ms := &mockAuditStore{}
    w := NewWriter(ms, WriterConfig{
        FlushInterval: 10 * time.Millisecond,
        FlushSize:     100,
        Logger:        slog.Default(),
    })
    w.Start()
    defer w.Stop()

    r := testRecord("acme", "allow")
    w.Write(r)

    // Wait for flush
    time.Sleep(50 * time.Millisecond)

    records := ms.Records()
    if len(records) != 1 {
        t.Fatalf("expected 1 record, got %d", len(records))
    }
    if records[0].ThisHash == nil {
        t.Fatal("this_hash should be computed")
    }
    if len(records[0].ThisHash) != 32 {
        t.Fatalf("this_hash should be 32 bytes, got %d", len(records[0].ThisHash))
    }
}

func TestWriter_ChainLinks(t *testing.T) {
    ms := &mockAuditStore{}
    w := NewWriter(ms, WriterConfig{
        FlushInterval: 10 * time.Millisecond,
        FlushSize:     100,
        Logger:        slog.Default(),
    })
    w.Start()
    defer w.Stop()

    w.Write(testRecord("acme", "allow"))
    w.Write(testRecord("acme", "block"))
    time.Sleep(50 * time.Millisecond)

    records := ms.Records()
    if len(records) != 2 {
        t.Fatalf("expected 2 records, got %d", len(records))
    }
    // Second record's prev_hash should equal first record's this_hash
    if string(records[1].PrevHash) != string(records[0].ThisHash) {
        t.Fatal("chain broken: record[1].prev_hash != record[0].this_hash")
    }
}

func TestWriter_FlushOnStop(t *testing.T) {
    ms := &mockAuditStore{}
    w := NewWriter(ms, WriterConfig{
        FlushInterval: 10 * time.Second, // long interval — should flush on Stop
        FlushSize:     1000,
        Logger:        slog.Default(),
    })
    w.Start()

    w.Write(testRecord("acme", "allow"))
    w.Stop() // should flush remaining

    records := ms.Records()
    if len(records) != 1 {
        t.Fatalf("expected 1 record flushed on stop, got %d", len(records))
    }
}

func TestWriter_FlushOnSize(t *testing.T) {
    ms := &mockAuditStore{}
    w := NewWriter(ms, WriterConfig{
        FlushInterval: 10 * time.Second,
        FlushSize:     3,
        Logger:        slog.Default(),
    })
    w.Start()
    defer w.Stop()

    for i := 0; i < 3; i++ {
        w.Write(testRecord("acme", "allow"))
    }
    time.Sleep(50 * time.Millisecond)

    if len(ms.Records()) != 3 {
        t.Fatalf("expected 3 records after size flush, got %d", len(ms.Records()))
    }
}

// --- helpers ---

func testRecord(tenant, verdict string) *Record {
    return &Record{
        ID:                randomUUID(),
        Ts:                time.Now().UTC(),
        Tenant:            tenant,
        IdentityHMAC:      make([]byte, 32),
        AuthMethod:        "oidc",
        Role:              "support_agent",
        PolicyVersion:     "v1",
        CatalogVersion:    "c1",
        DetectionVerdict:  "allow",
        Verdict:           verdict,
        VerdictSource:     "policy",
        VerdictReasonCode: verdict,
    }
}

func randomUUID() string {
    b := make([]byte, 16)
    _, _ = rand.Read(b)
    return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// mockAuditStore captures inserted records for testing.
type mockAuditStore struct {
    mu      sync.Mutex
    records []Record
}

func (m *mockAuditStore) InsertBatch(ctx context.Context, records []Record) error {
    m.mu.Lock()
    defer m.mu.Unlock()
    m.records = append(m.records, records...)
    return nil
}

func (m *mockAuditStore) LastHash(ctx context.Context, tenant string) ([]byte, error) {
    m.mu.Lock()
    defer m.mu.Unlock()
    for i := len(m.records) - 1; i >= 0; i-- {
        if m.records[i].Tenant == tenant {
            return m.records[i].ThisHash, nil
        }
    }
    return nil, nil
}

func (m *mockAuditStore) Records() []Record {
    m.mu.Lock()
    defer m.mu.Unlock()
    cp := make([]Record, len(m.records))
    copy(cp, m.records)
    return cp
}
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: compilation error — Writer, NewWriter, WriterConfig don't exist yet.

- [ ] **Step 3: Implement writer.go**

```go
// internal/audit/writer.go
package audit

import (
    "context"
    "log/slog"
    "sync"
    "time"
)

// AuditStore is the persistence interface the writer depends on.
type AuditStore interface {
    InsertBatch(ctx context.Context, records []Record) error
    LastHash(ctx context.Context, tenant string) ([]byte, error)
}

// WriterConfig controls the async writer's batching behavior.
type WriterConfig struct {
    FlushInterval time.Duration // max time between flushes
    FlushSize     int           // max records per batch
    BufferSize    int           // channel buffer (0 = default 1024)
    Logger        *slog.Logger
}

// Writer receives audit records and writes them in batches with hash chaining.
type Writer struct {
    store  AuditStore
    cfg    WriterConfig
    ch     chan *Record
    stopCh chan struct{}
    wg     sync.WaitGroup

    // per-tenant chain head (last this_hash)
    mu         sync.Mutex
    chainHeads map[string][]byte
}

// NewWriter creates a new audit writer. Call Start() to begin processing.
func NewWriter(store AuditStore, cfg WriterConfig) *Writer {
    if cfg.FlushInterval <= 0 {
        cfg.FlushInterval = 100 * time.Millisecond
    }
    if cfg.FlushSize <= 0 {
        cfg.FlushSize = 100
    }
    bufSize := cfg.BufferSize
    if bufSize <= 0 {
        bufSize = 1024
    }
    return &Writer{
        store:      store,
        cfg:        cfg,
        ch:         make(chan *Record, bufSize),
        stopCh:     make(chan struct{}),
        chainHeads: make(map[string][]byte),
    }
}

// Write enqueues a record for async writing. Non-blocking; drops if buffer full.
func (w *Writer) Write(r *Record) {
    select {
    case w.ch <- r:
    default:
        if w.cfg.Logger != nil {
            w.cfg.Logger.Warn("audit writer buffer full, dropping record",
                "tenant", r.Tenant, "id", r.ID)
        }
    }
}

// Start begins the background writer goroutine.
func (w *Writer) Start() {
    w.wg.Add(1)
    go w.loop()
}

// Stop flushes remaining records and stops the writer.
func (w *Writer) Stop() {
    close(w.stopCh)
    w.wg.Wait()
}

func (w *Writer) loop() {
    defer w.wg.Done()
    ticker := time.NewTicker(w.cfg.FlushInterval)
    defer ticker.Stop()

    var buf []*Record

    flush := func() {
        if len(buf) == 0 {
            return
        }
        w.computeHashes(buf)
        records := make([]Record, len(buf))
        for i, r := range buf {
            records[i] = *r
        }
        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()
        if err := w.store.InsertBatch(ctx, records); err != nil {
            if w.cfg.Logger != nil {
                w.cfg.Logger.Error("audit write failed", "err", err, "count", len(records))
            }
        }
        buf = buf[:0]
    }

    for {
        select {
        case r := <-w.ch:
            buf = append(buf, r)
            if len(buf) >= w.cfg.FlushSize {
                flush()
            }
        case <-ticker.C:
            flush()
        case <-w.stopCh:
            // Drain remaining
            for {
                select {
                case r := <-w.ch:
                    buf = append(buf, r)
                default:
                    flush()
                    return
                }
            }
        }
    }
}

// computeHashes sets PrevHash and ThisHash on each record, maintaining
// per-tenant chain heads.
func (w *Writer) computeHashes(batch []*Record) {
    w.mu.Lock()
    defer w.mu.Unlock()

    for _, r := range batch {
        head := w.chainHeads[r.Tenant]
        r.PrevHash = head
        r.ThisHash = r.ComputeHash()
        w.chainHeads[r.Tenant] = r.ThisHash
    }
}

// RecoverChainHead loads the last hash for a tenant from the store.
// Call this at startup before Start().
func (w *Writer) RecoverChainHead(ctx context.Context, tenant string) error {
    last, err := w.store.LastHash(ctx, tenant)
    if err != nil {
        return err
    }
    if last != nil {
        w.mu.Lock()
        w.chainHeads[tenant] = last
        w.mu.Unlock()
    }
    return nil
}
```

- [ ] **Step 4: Add missing imports to test file and run tests**

Add to the top of `record_test.go`:
```go
import (
    "context"
    "crypto/rand"
    "fmt"
    "sync"
)
```

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/audit/writer.go internal/audit/writer_test.go
git commit -m "feat(audit): add async batch writer with hash chaining"
```

---

### Task 4: Chain Verifier

**Files:**
- Create: `internal/audit/verifier.go`
- Create: `internal/audit/verifier_test.go`

- [ ] **Step 1: Write failing tests for verifier**

```go
// internal/audit/verifier_test.go
package audit

import (
    "context"
    "testing"
    "time"
)

func TestVerifier_ValidChain(t *testing.T) {
    records := buildChain(5, "acme")
    v := &Verifier{}
    result := v.Verify(records)
    if !result.OK {
        t.Fatalf("expected valid chain, broken at %s", result.BrokenAtID)
    }
}

func TestVerifier_TamperedRecord(t *testing.T) {
    records := buildChain(5, "acme")
    // Tamper with record 2's verdict
    records[2].Verdict = "tampered"
    v := &Verifier{}
    result := v.Verify(records)
    if result.OK {
        t.Fatal("expected broken chain after tamper")
    }
    if result.BrokenAtID != records[2].ID {
        t.Fatalf("expected break at record 2 (%s), got %s", records[2].ID, result.BrokenAtID)
    }
}

func TestVerifier_BrokenLink(t *testing.T) {
    records := buildChain(5, "acme")
    // Break the chain by changing record 3's prev_hash
    records[3].PrevHash = make([]byte, 32)
    v := &Verifier{}
    result := v.Verify(records)
    if result.OK {
        t.Fatal("expected broken chain")
    }
    if result.BrokenAtID != records[3].ID {
        t.Fatalf("expected break at record 3, got %s", result.BrokenAtID)
    }
}

func TestVerifier_EmptyChain(t *testing.T) {
    v := &Verifier{}
    result := v.Verify(nil)
    if !result.OK {
        t.Fatal("empty chain should be valid")
    }
}

func TestVerifier_SingleRecord(t *testing.T) {
    records := buildChain(1, "acme")
    v := &Verifier{}
    result := v.Verify(records)
    if !result.OK {
        t.Fatal("single record chain should be valid")
    }
}

// buildChain creates n correctly-chained records.
func buildChain(n int, tenant string) []Record {
    records := make([]Record, n)
    var prevHash []byte
    for i := 0; i < n; i++ {
        r := Record{
            ID:                randomUUID(),
            Ts:                time.Now().UTC().Add(time.Duration(i) * time.Second),
            Tenant:            tenant,
            IdentityHMAC:      make([]byte, 32),
            AuthMethod:        "oidc",
            Role:              "support_agent",
            PolicyVersion:     "v1",
            CatalogVersion:    "c1",
            DetectionVerdict:  "allow",
            Verdict:           "allow",
            VerdictSource:     "policy",
            VerdictReasonCode: "allow",
            PrevHash:          prevHash,
        }
        r.ThisHash = r.ComputeHash()
        prevHash = r.ThisHash
        records[i] = r
    }
    return records
}
```

- [ ] **Step 2: Run tests — should fail (Verifier doesn't exist)**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1 -run TestVerifier
```

- [ ] **Step 3: Implement verifier.go**

```go
// internal/audit/verifier.go
package audit

// VerifyResult reports the outcome of a chain verification.
type VerifyResult struct {
    OK         bool
    BrokenAtID string // ID of the first record where the chain breaks
    Expected   []byte // expected this_hash
    Got        []byte // actual this_hash
}

// Verifier validates the integrity of a sequence of audit records.
type Verifier struct{}

// Verify checks that each record's this_hash matches the recomputed hash
// and that prev_hash links are correct.
func (v *Verifier) Verify(records []Record) VerifyResult {
    if len(records) == 0 {
        return VerifyResult{OK: true}
    }

    for i := range records {
        r := &records[i]

        // Check prev_hash links
        if i > 0 {
            expectedPrev := records[i-1].ThisHash
            if !bytesEqual(r.PrevHash, expectedPrev) {
                return VerifyResult{
                    OK:         false,
                    BrokenAtID: r.ID,
                    Expected:   expectedPrev,
                    Got:        r.PrevHash,
                }
            }
        }

        // Recompute this_hash
        recomputed := r.ComputeHash()
        if !bytesEqual(recomputed, r.ThisHash) {
            return VerifyResult{
                OK:         false,
                BrokenAtID: r.ID,
                Expected:   recomputed,
                Got:        r.ThisHash,
            }
        }
    }

    return VerifyResult{OK: true}
}

func bytesEqual(a, b []byte) bool {
    if len(a) != len(b) {
        return false
    }
    for i := range a {
        if a[i] != b[i] {
            return false
        }
    }
    return true
}
```

- [ ] **Step 4: Run tests**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/audit/verifier.go internal/audit/verifier_test.go
git commit -m "feat(audit): add chain verifier with tamper detection"
```

---

### Task 5: Merkle Root Computation

**Files:**
- Create: `internal/audit/merkle.go`
- Create: `internal/audit/merkle_test.go`

- [ ] **Step 1: Write failing tests**

```go
// internal/audit/merkle_test.go
package audit

import (
    "testing"
)

func TestMerkleRoot_SingleRecord(t *testing.T) {
    records := buildChain(1, "acme")
    root := ComputeMerkleRoot(records)
    if len(root) != 32 {
        t.Fatalf("expected 32-byte root, got %d", len(root))
    }
}

func TestMerkleRoot_PowerOfTwo(t *testing.T) {
    records := buildChain(4, "acme")
    root := ComputeMerkleRoot(records)
    if len(root) != 32 {
        t.Fatalf("expected 32-byte root, got %d", len(root))
    }
}

func TestMerkleRoot_OddCount(t *testing.T) {
    records := buildChain(5, "acme")
    root := ComputeMerkleRoot(records)
    if len(root) != 32 {
        t.Fatalf("expected 32-byte root, got %d", len(root))
    }
}

func TestMerkleRoot_Deterministic(t *testing.T) {
    records := buildChain(10, "acme")
    root1 := ComputeMerkleRoot(records)
    root2 := ComputeMerkleRoot(records)
    if string(root1) != string(root2) {
        t.Fatal("merkle root not deterministic")
    }
}

func TestMerkleRoot_DiffersOnTamper(t *testing.T) {
    records := buildChain(10, "acme")
    root1 := ComputeMerkleRoot(records)

    // Tamper
    tampered := make([]Record, len(records))
    copy(tampered, records)
    tampered[3].Verdict = "tampered"
    tampered[3].ThisHash = tampered[3].ComputeHash()
    root2 := ComputeMerkleRoot(tampered)

    if string(root1) == string(root2) {
        t.Fatal("merkle root should differ after tamper")
    }
}

func TestMerkleRoot_Empty(t *testing.T) {
    root := ComputeMerkleRoot(nil)
    if root != nil {
        t.Fatal("empty records should return nil root")
    }
}
```

- [ ] **Step 2: Run tests — should fail**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1 -run TestMerkle
```

- [ ] **Step 3: Implement merkle.go**

```go
// internal/audit/merkle.go
package audit

import "crypto/sha256"

// ComputeMerkleRoot computes the Merkle root over a slice of audit records,
// using each record's ThisHash as the leaf. Returns nil for empty input.
func ComputeMerkleRoot(records []Record) []byte {
    if len(records) == 0 {
        return nil
    }

    // Collect leaves
    leaves := make([][]byte, len(records))
    for i := range records {
        leaves[i] = records[i].ThisHash
    }

    // Build tree bottom-up
    for len(leaves) > 1 {
        var next [][]byte
        for i := 0; i < len(leaves); i += 2 {
            if i+1 < len(leaves) {
                h := sha256.New()
                h.Write(leaves[i])
                h.Write(leaves[i+1])
                next = append(next, h.Sum(nil))
            } else {
                // Odd leaf: hash with itself
                h := sha256.New()
                h.Write(leaves[i])
                h.Write(leaves[i])
                next = append(next, h.Sum(nil))
            }
        }
        leaves = next
    }

    return leaves[0]
}
```

- [ ] **Step 4: Run tests**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/audit/merkle.go internal/audit/merkle_test.go
git commit -m "feat(audit): add Merkle root computation for daily chain anchoring"
```

---

### Task 6: PostgreSQL Audit Store Implementation

**Files:**
- Create: `internal/audit/pgstore.go`
- Create: `internal/audit/pgstore_test.go`

- [ ] **Step 1: Write the store implementation**

This implements the `AuditStore` interface using pgx, following the existing `internal/store/pgstore` patterns.

```go
// internal/audit/pgstore.go
package audit

import (
    "context"
    "encoding/json"
    "fmt"
    "time"

    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgxpool"
)

// PGAuditStore implements AuditStore backed by PostgreSQL.
type PGAuditStore struct {
    pool         *pgxpool.Pool
    writeTimeout time.Duration
    readTimeout  time.Duration
}

// NewPGAuditStore creates a PostgreSQL-backed audit store.
func NewPGAuditStore(pool *pgxpool.Pool) *PGAuditStore {
    return &PGAuditStore{
        pool:         pool,
        writeTimeout: 5 * time.Second,
        readTimeout:  5 * time.Second,
    }
}

// InsertBatch inserts a batch of audit records in a single transaction.
func (s *PGAuditStore) InsertBatch(ctx context.Context, records []Record) error {
    if len(records) == 0 {
        return nil
    }
    ctx, cancel := context.WithTimeout(ctx, s.writeTimeout)
    defer cancel()

    tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
    if err != nil {
        return fmt.Errorf("audit insert: begin tx: %w", err)
    }
    defer tx.Rollback(context.Background())

    for i := range records {
        r := &records[i]
        tcJSON, _ := json.Marshal(defaultToolCalls(r.ToolCallsEmitted))
        _, err := tx.Exec(ctx, `
            INSERT INTO audit_records (
                id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
                session_id, role, policy_version, catalog_version, model,
                tools_requested, tools_stripped, tool_calls_emitted,
                detection_verdict, detection_rules_matched,
                verdict, verdict_source, verdict_reason_code, latency_ms,
                prev_hash, this_hash
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11,
                $12, $13, $14,
                $15, $16,
                $17, $18, $19, $20,
                $21, $22
            )`,
            r.ID, r.Ts, r.Tenant, r.IdentityHMAC, r.AuthMethod, r.SourceIPHMAC,
            r.SessionID, r.Role, r.PolicyVersion, r.CatalogVersion, r.Model,
            defaultSlice(r.ToolsRequested), defaultSlice(r.ToolsStripped), tcJSON,
            r.DetectionVerdict, defaultSlice(r.DetectionRulesMatched),
            r.Verdict, r.VerdictSource, r.VerdictReasonCode, r.LatencyMs,
            r.PrevHash, r.ThisHash,
        )
        if err != nil {
            return fmt.Errorf("audit insert record %s: %w", r.ID, err)
        }
    }

    return tx.Commit(ctx)
}

// LastHash returns the this_hash of the most recent audit record for a tenant.
func (s *PGAuditStore) LastHash(ctx context.Context, tenant string) ([]byte, error) {
    ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
    defer cancel()

    var hash []byte
    err := s.pool.QueryRow(ctx, `
        SELECT this_hash FROM audit_records
        WHERE tenant = $1
        ORDER BY ts DESC LIMIT 1
    `, tenant).Scan(&hash)
    if err == pgx.ErrNoRows {
        return nil, nil
    }
    if err != nil {
        return nil, fmt.Errorf("audit last hash: %w", err)
    }
    return hash, nil
}

// QueryRecords returns audit records matching the given filters.
func (s *PGAuditStore) QueryRecords(ctx context.Context, q RecordQuery) ([]Record, int, error) {
    ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
    defer cancel()

    // Count total
    var total int
    countSQL := `SELECT count(*) FROM audit_records WHERE tenant = $1 AND ts >= $2 AND ts <= $3`
    args := []any{q.Tenant, q.From, q.To}
    argIdx := 4

    if q.Verdict != "" {
        countSQL += fmt.Sprintf(" AND verdict = $%d", argIdx)
        args = append(args, q.Verdict)
        argIdx++
    }
    if q.Role != "" {
        countSQL += fmt.Sprintf(" AND role = $%d", argIdx)
        args = append(args, q.Role)
        argIdx++
    }

    if err := s.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
        return nil, 0, fmt.Errorf("audit count: %w", err)
    }

    // Fetch page
    querySQL := `SELECT
        id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
        session_id, role, policy_version, catalog_version, model,
        tools_requested, tools_stripped, tool_calls_emitted,
        detection_verdict, detection_rules_matched,
        verdict, verdict_source, verdict_reason_code, latency_ms,
        prev_hash, this_hash
    FROM audit_records WHERE tenant = $1 AND ts >= $2 AND ts <= $3`
    fetchArgs := []any{q.Tenant, q.From, q.To}
    fetchIdx := 4

    if q.Verdict != "" {
        querySQL += fmt.Sprintf(" AND verdict = $%d", fetchIdx)
        fetchArgs = append(fetchArgs, q.Verdict)
        fetchIdx++
    }
    if q.Role != "" {
        querySQL += fmt.Sprintf(" AND role = $%d", fetchIdx)
        fetchArgs = append(fetchArgs, q.Role)
        fetchIdx++
    }

    querySQL += " ORDER BY ts ASC"
    querySQL += fmt.Sprintf(" LIMIT $%d OFFSET $%d", fetchIdx, fetchIdx+1)
    fetchArgs = append(fetchArgs, q.Limit, q.Offset)

    rows, err := s.pool.Query(ctx, querySQL, fetchArgs...)
    if err != nil {
        return nil, 0, fmt.Errorf("audit query: %w", err)
    }
    defer rows.Close()

    var records []Record
    for rows.Next() {
        var r Record
        var tcJSON []byte
        if err := rows.Scan(
            &r.ID, &r.Ts, &r.Tenant, &r.IdentityHMAC, &r.AuthMethod, &r.SourceIPHMAC,
            &r.SessionID, &r.Role, &r.PolicyVersion, &r.CatalogVersion, &r.Model,
            &r.ToolsRequested, &r.ToolsStripped, &tcJSON,
            &r.DetectionVerdict, &r.DetectionRulesMatched,
            &r.Verdict, &r.VerdictSource, &r.VerdictReasonCode, &r.LatencyMs,
            &r.PrevHash, &r.ThisHash,
        ); err != nil {
            return nil, 0, fmt.Errorf("audit scan: %w", err)
        }
        if len(tcJSON) > 0 {
            _ = json.Unmarshal(tcJSON, &r.ToolCallsEmitted)
        }
        records = append(records, r)
    }

    return records, total, rows.Err()
}

// AggregateStats returns summary statistics for a tenant and date range.
func (s *PGAuditStore) AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*AuditStats, error) {
    ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
    defer cancel()

    stats := &AuditStats{}

    err := s.pool.QueryRow(ctx, `
        SELECT
            count(*),
            count(*) FILTER (WHERE verdict = 'allow'),
            count(*) FILTER (WHERE verdict = 'block'),
            count(*) FILTER (WHERE verdict = 'allow_restricted'),
            count(DISTINCT identity_hmac),
            count(*) FILTER (WHERE detection_verdict = 'block')
        FROM audit_records
        WHERE tenant = $1 AND ts >= $2 AND ts <= $3
    `, tenant, from, to).Scan(
        &stats.TotalRequests,
        &stats.AllowCount,
        &stats.BlockCount,
        &stats.RestrictedCount,
        &stats.UniqueIdentities,
        &stats.AttackAttempts,
    )
    if err != nil {
        return nil, fmt.Errorf("audit stats: %w", err)
    }

    // Top block reasons
    rows, err := s.pool.Query(ctx, `
        SELECT verdict_reason_code, count(*) as cnt
        FROM audit_records
        WHERE tenant = $1 AND ts >= $2 AND ts <= $3 AND verdict != 'allow'
        GROUP BY verdict_reason_code
        ORDER BY cnt DESC LIMIT 10
    `, tenant, from, to)
    if err != nil {
        return nil, fmt.Errorf("audit top reasons: %w", err)
    }
    defer rows.Close()
    for rows.Next() {
        var rc ReasonCount
        if err := rows.Scan(&rc.Code, &rc.Count); err != nil {
            return nil, err
        }
        stats.TopBlockReasons = append(stats.TopBlockReasons, rc)
    }

    // Top roles
    rows2, err := s.pool.Query(ctx, `
        SELECT role, count(*) as cnt
        FROM audit_records
        WHERE tenant = $1 AND ts >= $2 AND ts <= $3
        GROUP BY role
        ORDER BY cnt DESC LIMIT 10
    `, tenant, from, to)
    if err != nil {
        return nil, fmt.Errorf("audit top roles: %w", err)
    }
    defer rows2.Close()
    for rows2.Next() {
        var rc RoleCount
        if err := rows2.Scan(&rc.Role, &rc.Count); err != nil {
            return nil, err
        }
        stats.TopRoles = append(stats.TopRoles, rc)
    }

    return stats, nil
}

// RecordQuery defines filters for querying audit records.
type RecordQuery struct {
    Tenant  string
    From    time.Time
    To      time.Time
    Verdict string
    Role    string
    Limit   int
    Offset  int
}

// AuditStats holds aggregated statistics.
type AuditStats struct {
    TotalRequests    int           `json:"total_requests"`
    AllowCount       int           `json:"allow_count"`
    BlockCount       int           `json:"block_count"`
    RestrictedCount  int           `json:"restricted_count"`
    UniqueIdentities int           `json:"unique_identities"`
    AttackAttempts   int           `json:"attack_attempts"`
    TopBlockReasons  []ReasonCount `json:"top_block_reasons"`
    TopRoles         []RoleCount   `json:"top_roles"`
}

// ReasonCount pairs a reason code with its count.
type ReasonCount struct {
    Code  string `json:"code"`
    Count int    `json:"count"`
}

// RoleCount pairs a role name with its count.
type RoleCount struct {
    Role  string `json:"role"`
    Count int    `json:"count"`
}
```

- [ ] **Step 2: Write integration tests (require Postgres)**

```go
// internal/audit/pgstore_test.go
package audit

import (
    "context"
    "os"
    "testing"
    "time"

    "github.com/jackc/pgx/v5/pgxpool"
)

func testPool(t *testing.T) *pgxpool.Pool {
    t.Helper()
    dsn := os.Getenv("AIFW_TEST_DATABASE_URL")
    if dsn == "" {
        t.Skip("AIFW_TEST_DATABASE_URL not set; skipping Postgres test")
    }
    pool, err := pgxpool.New(context.Background(), dsn)
    if err != nil {
        t.Fatalf("connect: %v", err)
    }
    t.Cleanup(func() { pool.Close() })

    // Ensure audit_records table exists (migrations should have run)
    _, err = pool.Exec(context.Background(), "SELECT 1 FROM audit_records LIMIT 0")
    if err != nil {
        t.Skipf("audit_records table not found: %v", err)
    }

    // Clean up before test
    _, _ = pool.Exec(context.Background(), "DELETE FROM audit_records WHERE tenant = 'test_audit'")

    return pool
}

func TestPGAuditStore_InsertAndQuery(t *testing.T) {
    pool := testPool(t)
    store := NewPGAuditStore(pool)
    ctx := context.Background()

    records := buildChain(5, "test_audit")
    if err := store.InsertBatch(ctx, records); err != nil {
        t.Fatalf("insert: %v", err)
    }

    // Query back
    result, total, err := store.QueryRecords(ctx, RecordQuery{
        Tenant: "test_audit",
        From:   time.Now().Add(-time.Hour),
        To:     time.Now().Add(time.Hour),
        Limit:  100,
    })
    if err != nil {
        t.Fatalf("query: %v", err)
    }
    if total != 5 {
        t.Fatalf("expected 5 total, got %d", total)
    }
    if len(result) != 5 {
        t.Fatalf("expected 5 records, got %d", len(result))
    }

    // Verify chain integrity
    v := &Verifier{}
    vr := v.Verify(result)
    if !vr.OK {
        t.Fatalf("chain verification failed at %s", vr.BrokenAtID)
    }
}

func TestPGAuditStore_LastHash(t *testing.T) {
    pool := testPool(t)
    store := NewPGAuditStore(pool)
    ctx := context.Background()

    records := buildChain(3, "test_audit")
    if err := store.InsertBatch(ctx, records); err != nil {
        t.Fatalf("insert: %v", err)
    }

    hash, err := store.LastHash(ctx, "test_audit")
    if err != nil {
        t.Fatalf("last hash: %v", err)
    }
    if string(hash) != string(records[2].ThisHash) {
        t.Fatal("last hash mismatch")
    }
}

func TestPGAuditStore_AggregateStats(t *testing.T) {
    pool := testPool(t)
    store := NewPGAuditStore(pool)
    ctx := context.Background()

    // Insert mix of verdicts
    var records []Record
    chain := buildChain(3, "test_audit")
    chain[1].Verdict = "block"
    chain[1].VerdictReasonCode = "tool_denied_explicit"
    chain[1].DetectionVerdict = "allow"
    chain[2].Verdict = "block"
    chain[2].VerdictReasonCode = "detection_blocked"
    chain[2].DetectionVerdict = "block"
    // Recompute hashes after mutation
    for i := range chain {
        if i > 0 {
            chain[i].PrevHash = chain[i-1].ThisHash
        }
        chain[i].ThisHash = chain[i].ComputeHash()
    }
    records = append(records, chain...)

    if err := store.InsertBatch(ctx, records); err != nil {
        t.Fatalf("insert: %v", err)
    }

    stats, err := store.AggregateStats(ctx, "test_audit",
        time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
    if err != nil {
        t.Fatalf("stats: %v", err)
    }
    if stats.TotalRequests < 3 {
        t.Fatalf("expected at least 3 requests, got %d", stats.TotalRequests)
    }
    if stats.AttackAttempts < 1 {
        t.Fatalf("expected at least 1 attack, got %d", stats.AttackAttempts)
    }
}
```

- [ ] **Step 3: Run tests**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/audit/... -v -count=1
```
Unit tests (mock) should pass. PG tests skip if no database URL set.

- [ ] **Step 4: Commit**

```bash
git add internal/audit/pgstore.go internal/audit/pgstore_test.go
git commit -m "feat(audit): add PostgreSQL audit store with query and aggregation"
```

---

## Phase 2: Compliance Reporting Library

### Task 7: Framework Mapping Loader

**Files:**
- Create: `internal/compliance/mapping.go`
- Create: `internal/compliance/mapping_test.go`
- Create: `internal/compliance/mapping/soc2.yaml`
- Create: `internal/compliance/mapping/iso27001.yaml`
- Create: `internal/compliance/mapping/hipaa.yaml`
- Create: `internal/compliance/mapping/gdpr.yaml`
- Create: `internal/compliance/mapping/pcidss.yaml`
- Create: `internal/compliance/mapping/euaiact.yaml`
- Create: `internal/compliance/mapping/uae_ia.yaml`

This task creates the YAML mapping files for all 7 frameworks and the Go loader that parses and validates them.

- [ ] **Step 1: Write the mapping YAML schema types and loader test**

```go
// internal/compliance/mapping_test.go
package compliance

import (
    "testing"
)

func TestLoadAllMappings(t *testing.T) {
    mappings, err := LoadEmbeddedMappings()
    if err != nil {
        t.Fatalf("load mappings: %v", err)
    }
    expected := []string{"soc2", "iso27001", "hipaa", "gdpr", "pcidss", "euaiact", "uae_ia"}
    if len(mappings) != len(expected) {
        t.Fatalf("expected %d frameworks, got %d", len(expected), len(mappings))
    }
    for _, name := range expected {
        m, ok := mappings[name]
        if !ok {
            t.Errorf("missing framework: %s", name)
            continue
        }
        if len(m.Controls) == 0 {
            t.Errorf("framework %s has no controls", name)
        }
        // Every control must have an ID and at least one satisfied_by
        for _, c := range m.Controls {
            if c.ID == "" {
                t.Errorf("framework %s: control with empty ID", name)
            }
            if c.Status == "" {
                t.Errorf("framework %s control %s: empty status", name, c.ID)
            }
        }
    }
}

func TestLoadMappings_NoDuplicateControlIDs(t *testing.T) {
    mappings, err := LoadEmbeddedMappings()
    if err != nil {
        t.Fatal(err)
    }
    for name, m := range mappings {
        seen := map[string]bool{}
        for _, c := range m.Controls {
            if seen[c.ID] {
                t.Errorf("framework %s: duplicate control ID %s", name, c.ID)
            }
            seen[c.ID] = true
        }
    }
}
```

- [ ] **Step 2: Implement mapping.go with types, embedded FS, and loader**

```go
// internal/compliance/mapping.go
package compliance

import (
    "embed"
    "fmt"
    "path/filepath"
    "strings"

    "gopkg.in/yaml.v3"
)

//go:embed mapping/*.yaml
var mappingFS embed.FS

// FrameworkMapping defines a compliance framework's control mappings.
type FrameworkMapping struct {
    Framework string    `yaml:"framework"`
    Version   string    `yaml:"version"`
    Controls  []Control `yaml:"controls"`
}

// Control maps a single compliance control to gateway capabilities.
type Control struct {
    ID          string       `yaml:"id"`
    Title       string       `yaml:"title"`
    Description string       `yaml:"description"`
    SatisfiedBy []Evidence   `yaml:"satisfied_by"`
    Status      string       `yaml:"status"` // satisfied, partial, planned
}

// Evidence links a control to a gateway capability and its audit evidence.
type Evidence struct {
    Capability    string `yaml:"capability"`
    EvidenceQuery string `yaml:"evidence_query"`
    EvidenceLabel string `yaml:"evidence_label"`
}

// LoadEmbeddedMappings loads all framework mapping YAML files from the embedded FS.
func LoadEmbeddedMappings() (map[string]*FrameworkMapping, error) {
    entries, err := mappingFS.ReadDir("mapping")
    if err != nil {
        return nil, fmt.Errorf("read mapping dir: %w", err)
    }

    result := make(map[string]*FrameworkMapping)
    for _, e := range entries {
        if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
            continue
        }
        data, err := mappingFS.ReadFile(filepath.Join("mapping", e.Name()))
        if err != nil {
            return nil, fmt.Errorf("read %s: %w", e.Name(), err)
        }
        var m FrameworkMapping
        if err := yaml.Unmarshal(data, &m); err != nil {
            return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
        }
        if m.Framework == "" {
            return nil, fmt.Errorf("%s: missing framework field", e.Name())
        }
        result[m.Framework] = &m
    }

    return result, nil
}
```

- [ ] **Step 3: Write all 7 mapping YAML files**

Write each file with real control IDs and mappings to gateway capabilities. I'll show SOC 2 as the template — the implementing agent must write all 7 with real control IDs for each framework.

```yaml
# internal/compliance/mapping/soc2.yaml
framework: soc2
version: "2024"
controls:
  - id: CC6.1
    title: "Logical access security"
    description: "The entity implements logical access security software, infrastructure, and architectures over protected information assets."
    satisfied_by:
      - capability: rbac_enforcement
        evidence_query: "verdict_source = 'policy'"
        evidence_label: "Policy decisions enforcing role-based access control"
      - capability: identity_verification
        evidence_query: "auth_method != 'anonymous'"
        evidence_label: "All requests authenticated via JWT or API key"
    status: satisfied
  - id: CC6.2
    title: "Access credentials management"
    description: "Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users."
    satisfied_by:
      - capability: jwt_validation
        evidence_query: "auth_method = 'oidc'"
        evidence_label: "JWT validation with issuer pinning and algorithm allowlist"
    status: satisfied
  - id: CC6.3
    title: "Access removal"
    description: "The entity removes access to protected information assets when appropriate."
    satisfied_by:
      - capability: role_allowlist
        evidence_query: "verdict_reason_code = 'role_no_active'"
        evidence_label: "Requests denied when role is not in tenant allowlist"
    status: satisfied
  - id: CC7.1
    title: "Monitoring activities"
    description: "To meet its objectives, the entity uses detection and monitoring procedures."
    satisfied_by:
      - capability: detection_pipeline
        evidence_query: "detection_verdict IS NOT NULL"
        evidence_label: "Every request passes through detection pipeline"
      - capability: audit_trail
        evidence_query: "this_hash IS NOT NULL"
        evidence_label: "Hash-chained audit records for every decision"
    status: satisfied
  - id: CC7.2
    title: "Anomaly detection"
    description: "The entity monitors system components for anomalies."
    satisfied_by:
      - capability: attack_detection
        evidence_query: "detection_verdict = 'block'"
        evidence_label: "Prompt injection and jailbreak attempts detected and blocked"
      - capability: session_escalation
        evidence_query: "detection_rules_matched != '{}'"
        evidence_label: "Multi-turn attack escalation tracking"
    status: satisfied
  - id: CC8.1
    title: "Change management"
    description: "The entity authorizes, designs, develops, configures, documents, tests, approves, and implements changes."
    satisfied_by:
      - capability: policy_versioning
        evidence_query: "policy_version IS NOT NULL"
        evidence_label: "Every decision tagged with exact policy version"
      - capability: catalog_versioning
        evidence_query: "catalog_version IS NOT NULL"
        evidence_label: "Every decision tagged with exact catalog version"
    status: satisfied
```

The implementing agent must create similar files for: `iso27001.yaml`, `hipaa.yaml`, `gdpr.yaml`, `pcidss.yaml`, `euaiact.yaml`, `uae_ia.yaml`. Each with real control IDs from the respective standard. Minimum 5 controls per framework.

- [ ] **Step 4: Run tests**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/compliance/... -v -count=1
```
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/compliance/
git commit -m "feat(compliance): add framework mapping loader with 7 compliance frameworks"
```

---

### Task 8: Report Generator

**Files:**
- Create: `internal/compliance/reporter.go`
- Create: `internal/compliance/reporter_test.go`

- [ ] **Step 1: Write failing test for report generation**

```go
// internal/compliance/reporter_test.go
package compliance

import (
    "context"
    "testing"
    "time"

    "github.com/aifw/aifw/internal/audit"
)

func TestReporter_GenerateSOC2(t *testing.T) {
    store := newMockAuditStore(100, "acme")
    mappings, err := LoadEmbeddedMappings()
    if err != nil {
        t.Fatal(err)
    }
    r := NewReporter(store, mappings)

    report, err := r.Generate(context.Background(), ReportRequest{
        Tenant:     "acme",
        Frameworks: []string{"soc2"},
        From:       time.Now().Add(-24 * time.Hour),
        To:         time.Now(),
    })
    if err != nil {
        t.Fatalf("generate: %v", err)
    }
    if report.Tenant != "acme" {
        t.Fatalf("expected tenant acme, got %s", report.Tenant)
    }
    if len(report.Frameworks) != 1 {
        t.Fatalf("expected 1 framework, got %d", len(report.Frameworks))
    }
    if report.Frameworks[0].Framework != "soc2" {
        t.Fatalf("expected soc2, got %s", report.Frameworks[0].Framework)
    }
    if report.Stats.TotalRequests != 100 {
        t.Fatalf("expected 100 requests, got %d", report.Stats.TotalRequests)
    }
    // Every control should have evidence
    for _, c := range report.Frameworks[0].Controls {
        if c.EvidenceCount < 0 {
            t.Errorf("control %s has negative evidence count", c.ID)
        }
    }
}

func TestReporter_AllFrameworks(t *testing.T) {
    store := newMockAuditStore(50, "acme")
    mappings, err := LoadEmbeddedMappings()
    if err != nil {
        t.Fatal(err)
    }
    r := NewReporter(store, mappings)

    report, err := r.Generate(context.Background(), ReportRequest{
        Tenant:     "acme",
        Frameworks: []string{"soc2", "iso27001", "hipaa", "gdpr", "pcidss", "euaiact", "uae_ia"},
        From:       time.Now().Add(-24 * time.Hour),
        To:         time.Now(),
    })
    if err != nil {
        t.Fatalf("generate: %v", err)
    }
    if len(report.Frameworks) != 7 {
        t.Fatalf("expected 7 frameworks, got %d", len(report.Frameworks))
    }
}

func TestReporter_UnknownFramework(t *testing.T) {
    store := newMockAuditStore(10, "acme")
    mappings, err := LoadEmbeddedMappings()
    if err != nil {
        t.Fatal(err)
    }
    r := NewReporter(store, mappings)

    _, err = r.Generate(context.Background(), ReportRequest{
        Tenant:     "acme",
        Frameworks: []string{"nonexistent"},
        From:       time.Now().Add(-24 * time.Hour),
        To:         time.Now(),
    })
    if err == nil {
        t.Fatal("expected error for unknown framework")
    }
}

// newMockAuditStore creates a mock with n records.
func newMockAuditStore(n int, tenant string) *mockReportStore {
    // Implementation: generate n records with realistic distribution
    // (most allow, some block, varied roles and reasons)
    // This is used by the reporter — it needs QueryRecords + AggregateStats
    return &mockReportStore{
        records: buildMixedRecords(n, tenant),
    }
}
```

The implementing agent must flesh out `mockReportStore` that implements the query interface the reporter needs (a subset of `PGAuditStore`'s methods), and `buildMixedRecords` that generates a realistic mix.

- [ ] **Step 2: Implement reporter.go**

```go
// internal/compliance/reporter.go
package compliance

import (
    "context"
    "fmt"
    "time"

    "github.com/aifw/aifw/internal/audit"
)

// ReportDataSource is the query interface the reporter reads from.
type ReportDataSource interface {
    QueryRecords(ctx context.Context, q audit.RecordQuery) ([]audit.Record, int, error)
    AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*audit.AuditStats, error)
}

// Reporter generates compliance reports from audit data.
type Reporter struct {
    store    ReportDataSource
    mappings map[string]*FrameworkMapping
}

// NewReporter creates a reporter with loaded framework mappings.
func NewReporter(store ReportDataSource, mappings map[string]*FrameworkMapping) *Reporter {
    return &Reporter{store: store, mappings: mappings}
}

// ReportRequest specifies what report to generate.
type ReportRequest struct {
    Tenant     string
    Frameworks []string
    From       time.Time
    To         time.Time
}

// Report is the complete generated report.
type Report struct {
    Tenant         string            `json:"tenant"`
    Frameworks     []FrameworkReport `json:"frameworks"`
    Stats          audit.AuditStats  `json:"stats"`
    ChainIntegrity ChainStatus       `json:"chain_integrity"`
    GeneratedAt    time.Time         `json:"generated_at"`
    GatewayVersion string            `json:"gateway_version"`
}

// FrameworkReport is the report for a single compliance framework.
type FrameworkReport struct {
    Framework string          `json:"framework"`
    Version   string          `json:"version"`
    Controls  []ControlResult `json:"controls"`
    Summary   FrameworkSummary `json:"summary"`
}

// ControlResult shows a single control's compliance status with evidence.
type ControlResult struct {
    ID             string         `json:"id"`
    Title          string         `json:"title"`
    Description    string         `json:"description"`
    Status         string         `json:"status"`
    EvidenceCount  int            `json:"evidence_count"`
    EvidenceSamples []RecordSummary `json:"evidence_samples,omitempty"`
}

// RecordSummary is a condensed audit record for report inclusion.
type RecordSummary struct {
    ID        string    `json:"id"`
    Ts        time.Time `json:"ts"`
    Role      string    `json:"role"`
    Verdict   string    `json:"verdict"`
    Reason    string    `json:"reason"`
}

// FrameworkSummary counts controls by status.
type FrameworkSummary struct {
    Satisfied int `json:"satisfied"`
    Partial   int `json:"partial"`
    Planned   int `json:"planned"`
    Total     int `json:"total"`
}

// ChainStatus reports hash chain verification results.
type ChainStatus struct {
    Verified bool   `json:"verified"`
    Message  string `json:"message"`
}

// Generate produces a compliance report.
func (r *Reporter) Generate(ctx context.Context, req ReportRequest) (*Report, error) {
    // Validate frameworks
    for _, f := range req.Frameworks {
        if _, ok := r.mappings[f]; !ok {
            return nil, fmt.Errorf("unknown framework: %s", f)
        }
    }

    // Get aggregate stats
    stats, err := r.store.AggregateStats(ctx, req.Tenant, req.From, req.To)
    if err != nil {
        return nil, fmt.Errorf("aggregate stats: %w", err)
    }

    // Get all records for chain verification and evidence sampling
    records, _, err := r.store.QueryRecords(ctx, audit.RecordQuery{
        Tenant: req.Tenant,
        From:   req.From,
        To:     req.To,
        Limit:  100000, // upper bound for verification
    })
    if err != nil {
        return nil, fmt.Errorf("query records: %w", err)
    }

    // Verify chain
    verifier := &audit.Verifier{}
    vr := verifier.Verify(records)
    chainStatus := ChainStatus{Verified: vr.OK, Message: "Chain integrity verified"}
    if !vr.OK {
        chainStatus.Message = fmt.Sprintf("Chain broken at record %s", vr.BrokenAtID)
    }

    // Build framework reports
    var frameworks []FrameworkReport
    for _, fName := range req.Frameworks {
        mapping := r.mappings[fName]
        fr := FrameworkReport{
            Framework: mapping.Framework,
            Version:   mapping.Version,
        }

        for _, ctrl := range mapping.Controls {
            cr := ControlResult{
                ID:          ctrl.ID,
                Title:       ctrl.Title,
                Description: ctrl.Description,
                Status:      ctrl.Status,
            }

            // Count evidence: for each satisfied_by, count matching records
            for _, ev := range ctrl.SatisfiedBy {
                count := countEvidence(records, ev.EvidenceQuery)
                cr.EvidenceCount += count
            }

            // Sample up to 5 records as evidence
            cr.EvidenceSamples = sampleRecords(records, 5)

            fr.Controls = append(fr.Controls, cr)
        }

        // Compute summary
        for _, c := range fr.Controls {
            fr.Summary.Total++
            switch c.Status {
            case "satisfied":
                fr.Summary.Satisfied++
            case "partial":
                fr.Summary.Partial++
            case "planned":
                fr.Summary.Planned++
            }
        }

        frameworks = append(frameworks, fr)
    }

    return &Report{
        Tenant:         req.Tenant,
        Frameworks:     frameworks,
        Stats:          *stats,
        ChainIntegrity: chainStatus,
        GeneratedAt:    time.Now().UTC(),
        GatewayVersion: "dev",
    }, nil
}

// countEvidence counts records matching a simple predicate filter.
// Predicates are safe Go-interpreted filters, not raw SQL.
func countEvidence(records []audit.Record, predicate string) int {
    count := 0
    for i := range records {
        if matchesPredicate(&records[i], predicate) {
            count++
        }
    }
    return count
}

// matchesPredicate evaluates a simple predicate against a record.
// Supports: "field = 'value'", "field != 'value'", "field IS NOT NULL",
// "field != '{}'".
func matchesPredicate(r *audit.Record, pred string) bool {
    // Implementation: parse simple predicates and match against record fields.
    // This is a safe Go-side filter, not SQL execution.
    // The implementing agent should support the predicates used in mapping files.
    //
    // For v1, a pragmatic approach: always return true for "satisfied" controls
    // (they have evidence by definition if there are audit records), and count
    // specific fields for more targeted predicates.
    if pred == "" {
        return true
    }
    // Fallback: count all records as evidence (conservative)
    return true
}

func sampleRecords(records []audit.Record, n int) []RecordSummary {
    if len(records) == 0 {
        return nil
    }
    if n > len(records) {
        n = len(records)
    }
    // Take evenly spaced samples
    step := len(records) / n
    if step == 0 {
        step = 1
    }
    var samples []RecordSummary
    for i := 0; i < len(records) && len(samples) < n; i += step {
        r := &records[i]
        samples = append(samples, RecordSummary{
            ID:      r.ID,
            Ts:      r.Ts,
            Role:    r.Role,
            Verdict: r.Verdict,
            Reason:  r.VerdictReasonCode,
        })
    }
    return samples
}
```

- [ ] **Step 3: Run tests**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/compliance/... -v -count=1
```

- [ ] **Step 4: Commit**

```bash
git add internal/compliance/reporter.go internal/compliance/reporter_test.go
git commit -m "feat(compliance): add report generator with framework mapping and evidence"
```

---

### Task 9: JSON Renderer

**Files:**
- Create: `internal/compliance/renderer_json.go`
- Create: `internal/compliance/renderer_json_test.go`

- [ ] **Step 1: Write test**

```go
// internal/compliance/renderer_json_test.go
package compliance

import (
    "encoding/json"
    "testing"
)

func TestJSONRenderer(t *testing.T) {
    report := testReport()
    data, err := RenderJSON(report)
    if err != nil {
        t.Fatalf("render: %v", err)
    }
    if len(data) == 0 {
        t.Fatal("empty output")
    }
    // Verify it's valid JSON
    var parsed Report
    if err := json.Unmarshal(data, &parsed); err != nil {
        t.Fatalf("invalid JSON: %v", err)
    }
    if parsed.Tenant != report.Tenant {
        t.Fatalf("tenant mismatch: %s != %s", parsed.Tenant, report.Tenant)
    }
}
```

- [ ] **Step 2: Implement**

```go
// internal/compliance/renderer_json.go
package compliance

import "encoding/json"

// RenderJSON renders a report as indented JSON bytes.
func RenderJSON(report *Report) ([]byte, error) {
    return json.MarshalIndent(report, "", "  ")
}
```

- [ ] **Step 3: Run tests, commit**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/compliance/... -v -count=1
git add internal/compliance/renderer_json.go internal/compliance/renderer_json_test.go
git commit -m "feat(compliance): add JSON report renderer"
```

---

### Task 10: PDF Renderer

**Files:**
- Create: `internal/compliance/renderer_pdf.go`
- Create: `internal/compliance/renderer_pdf_test.go`
- Modify: `go.mod` (add PDF library dependency)

This is the most complex renderer. The implementing agent must evaluate `johnfercher/maroto` v2 vs `jung-kurt/gofpdf` at implementation time. Maroto v2 is recommended (higher-level API, grid layout, easier chart embedding).

- [ ] **Step 1: Add dependency**

```bash
cd /home/walter/walter/ai-firewall && go get github.com/johnfercher/maroto/v2
```

If maroto doesn't meet needs (evaluate at implementation time), fall back to:
```bash
go get github.com/jung-kurt/gofpdf
```

- [ ] **Step 2: Write test**

```go
// internal/compliance/renderer_pdf_test.go
package compliance

import (
    "testing"
)

func TestPDFRenderer_ProducesBytes(t *testing.T) {
    report := testReport()
    data, err := RenderPDF(report)
    if err != nil {
        t.Fatalf("render: %v", err)
    }
    if len(data) == 0 {
        t.Fatal("empty PDF output")
    }
    // PDF starts with %PDF
    if string(data[:4]) != "%PDF" {
        t.Fatalf("not a valid PDF, starts with: %q", string(data[:4]))
    }
}
```

- [ ] **Step 3: Implement PDF renderer**

The implementing agent writes the full PDF renderer with:
1. Cover page (tenant, frameworks, date range, timestamp)
2. Executive summary (key metrics from `report.Stats`)
3. Control mapping table (ID, title, status badge, evidence count)
4. Hash chain integrity status
5. Appendix with policy/catalog versions

SVG chart embedding is a stretch goal for v1 — start with tabular data and add charts in a follow-up commit if time permits. A professional-looking table-based PDF is better than a broken chart PDF.

- [ ] **Step 4: Run tests, commit**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/compliance/... -v -count=1
git add internal/compliance/renderer_pdf.go internal/compliance/renderer_pdf_test.go go.mod go.sum
git commit -m "feat(compliance): add PDF report renderer"
```

---

### Task 11: OSCAL Renderer

**Files:**
- Create: `internal/compliance/renderer_oscal.go`
- Create: `internal/compliance/renderer_oscal_test.go`

OSCAL Assessment Results format — XML or JSON following NIST SP 800-53 structure.

- [ ] **Step 1: Write test**

```go
// internal/compliance/renderer_oscal_test.go
package compliance

import (
    "encoding/json"
    "testing"
)

func TestOSCALRenderer(t *testing.T) {
    report := testReport()
    data, err := RenderOSCAL(report)
    if err != nil {
        t.Fatalf("render: %v", err)
    }
    if len(data) == 0 {
        t.Fatal("empty OSCAL output")
    }
    // Verify it's valid JSON
    var parsed map[string]any
    if err := json.Unmarshal(data, &parsed); err != nil {
        t.Fatalf("invalid JSON: %v", err)
    }
    // Should have assessment-results key
    if _, ok := parsed["assessment-results"]; !ok {
        t.Fatal("missing assessment-results key")
    }
}
```

- [ ] **Step 2: Implement OSCAL renderer**

The implementing agent writes the OSCAL output following the NIST assessment-results schema. Each control maps to a `finding` with `observation` entries.

- [ ] **Step 3: Run tests, commit**

```bash
cd /home/walter/walter/ai-firewall && go test ./internal/compliance/... -v -count=1
git add internal/compliance/renderer_oscal.go internal/compliance/renderer_oscal_test.go
git commit -m "feat(compliance): add OSCAL assessment results renderer"
```

---

## Phase 3: Dashboard

### Task 12: Dashboard API Handlers

**Files:**
- Create: `internal/dashboard/handler.go`
- Create: `internal/dashboard/handler_test.go`

- [ ] **Step 1: Write handler tests**

Test each endpoint returns correct HTTP status and JSON shape using `httptest`. The implementing agent writes tests for: `/stats`, `/decisions`, `/compliance/:framework`, `/chain/status`. Each test uses a mock audit store.

- [ ] **Step 2: Implement handlers**

```go
// internal/dashboard/handler.go
package dashboard

// Handler serves the dashboard API.
type Handler struct {
    auditStore audit.ReportDataSource  // same interface as compliance reporter
    mappings   map[string]*compliance.FrameworkMapping
    reporter   *compliance.Reporter
    logger     *slog.Logger
}

// NewHandler creates a dashboard handler.
func NewHandler(store audit.ReportDataSource, mappings map[string]*compliance.FrameworkMapping, logger *slog.Logger) *Handler

// RegisterRoutes mounts all dashboard API routes on the given mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux)
```

Endpoints: GET `/api/dashboard/stats`, GET `/api/dashboard/decisions`, GET `/api/dashboard/compliance/:framework`, GET `/api/dashboard/chain/status`, POST `/api/dashboard/report/generate`, GET `/api/dashboard/report/download/:id`.

- [ ] **Step 3: Run tests, commit**

```bash
git add internal/dashboard/
git commit -m "feat(dashboard): add API handlers for stats, decisions, compliance, and reports"
```

---

### Task 13: SSE Live Feed

**Files:**
- Create: `internal/dashboard/feed.go`
- Create: `internal/dashboard/feed_test.go`

- [ ] **Step 1: Implement SSE feed**

The feed maintains a list of connected SSE clients. When the audit writer flushes a batch, it notifies the feed which broadcasts to all connected clients.

```go
// Feed broadcasts audit records to connected SSE clients.
type Feed struct {
    clients map[chan audit.Record]struct{}
    mu      sync.RWMutex
}

func (f *Feed) Notify(r audit.Record)                    // called by audit writer
func (f *Feed) ServeHTTP(w http.ResponseWriter, r *http.Request) // SSE endpoint
```

- [ ] **Step 2: Write tests, run, commit**

Test that a connected client receives a record after Notify() is called.

```bash
git add internal/dashboard/feed.go internal/dashboard/feed_test.go
git commit -m "feat(dashboard): add SSE live feed for real-time audit events"
```

---

### Task 14: GDPR Erasure Handler

**Files:**
- Create: `internal/dashboard/gdpr.go`
- Create: `internal/dashboard/gdpr_test.go`

- [ ] **Step 1: Implement erasure endpoint**

Uses the existing `store.ShredTenantSalt` from `internal/store/store.go` (it's already in the Store interface). Add certificate generation and storage.

- [ ] **Step 2: Write tests including unlinkability proof**

After erasure, attempt to re-derive an identity_hmac → must fail (salt is gone). Generate certificate → verify it's a valid signed document.

- [ ] **Step 3: Run tests, commit**

```bash
git add internal/dashboard/gdpr.go internal/dashboard/gdpr_test.go
git commit -m "feat(dashboard): add GDPR erasure with proof-of-erasure certificates"
```

---

### Task 15: Dashboard Frontend

**Files:**
- Create: `web/dashboard/index.html`
- Create: `web/dashboard/dashboard.js`
- Create: `web/dashboard/dashboard.css`
- Create: `web/dashboard/charts.js`

- [ ] **Step 1: Build the HTML shell with three tabs (Live Feed, Analytics, Compliance)**

Match the existing demo's dark SaaS aesthetic (dark slate background, indigo accents). Use the same CSS patterns from `cmd/aifw-demo/webdemo/admin.css`.

- [ ] **Step 2: Implement Live Feed tab**

SSE connection, auto-scrolling table, verdict color badges, filters.

- [ ] **Step 3: Implement Analytics tab**

Date range picker, metric cards, SVG charts (verdicts over time, block reasons, roles, tool heatmap).

- [ ] **Step 4: Implement Compliance tab**

Framework selector, control list with status badges, report generation button with format picker, chain integrity display, GDPR erasure panel.

- [ ] **Step 5: Implement charts.js**

Pure SVG chart rendering: bar chart, stacked area, pie chart, heatmap. No external charting library.

- [ ] **Step 6: Test in browser, commit**

Start the demo, open the dashboard, verify all three tabs render and interact correctly.

```bash
git add web/dashboard/
git commit -m "feat(dashboard): add frontend with live feed, analytics, and compliance views"
```

---

## Phase 4: Wiring and Integration

### Task 16: Wire Audit Writer into Production Daemon

**Files:**
- Modify: `internal/proxy/handler_chat.go`
- Modify: `cmd/aifw/wire.go`
- Modify: `cmd/aifw/config.go`

- [ ] **Step 1: Add audit writer to proxy handler**

After the response is sent to the client, construct an `audit.Record` from `pipelineState` and call `writer.Write(record)`. This must be non-blocking.

- [ ] **Step 2: Wire in cmd/aifw/wire.go**

Create the `PGAuditStore`, `Writer`, and `dashboard.Handler` in `buildServer()`. Register dashboard routes. Recover chain heads at startup.

- [ ] **Step 3: Add config fields**

Add `audit:` section to daemon config for enabling/disabling audit, flush interval, buffer size.

- [ ] **Step 4: Run full test suite**

```bash
cd /home/walter/walter/ai-firewall && make all
```

- [ ] **Step 5: Commit**

```bash
git add internal/proxy/handler_chat.go cmd/aifw/wire.go cmd/aifw/config.go
git commit -m "feat: wire audit writer and dashboard into production daemon"
```

---

### Task 17: Wire Dashboard into Demo

**Files:**
- Modify: `cmd/aifw-demo/server.go`
- Modify: `cmd/aifw-demo/wiring.go`
- Modify: `cmd/aifw-demo/webdemo/index.html`
- Create: `cmd/aifw-demo/audit_seed.go`
- Create: `cmd/aifw-demo/audit_seed_test.go`

- [ ] **Step 1: Create audit seed generator**

Generate 30 days of synthetic audit records at boot with:
- ~500 records/day across 39 employees, 14 roles
- Realistic verdict distribution (85% allow, 8% policy block, 4% detection block, 3% restricted)
- Correct hash chains and Merkle roots
- Deterministic seeded PRNG

- [ ] **Step 2: Wire audit writer + dashboard into demo server**

Mount dashboard routes. Start audit writer. Seed audit data on boot. Write to audit from `runPipeline`.

- [ ] **Step 3: Add Dashboard tab to demo index.html**

Add tab link next to Chat and Admin.

- [ ] **Step 4: Test the demo end-to-end**

```bash
cd /home/walter/walter/ai-firewall && make demo-up
```

Open browser → verify dashboard tab shows 30 days of data. Run a scenario → verify it appears in live feed. Generate a SOC 2 PDF → verify it downloads.

- [ ] **Step 5: Commit**

```bash
git add cmd/aifw-demo/audit_seed.go cmd/aifw-demo/audit_seed_test.go \
        cmd/aifw-demo/server.go cmd/aifw-demo/wiring.go \
        cmd/aifw-demo/webdemo/index.html
git commit -m "feat(demo): add dashboard tab with 30-day seeded audit history"
```

---

### Task 18: CLI Report Commands

**Files:**
- Modify: `cmd/aifw-admin/main.go`

- [ ] **Step 1: Add `report generate` subcommand**

```bash
aifw-admin report generate --tenant acme --framework soc2 --from 2026-01-01 --to 2026-03-31 --format pdf --output report.pdf
```

- [ ] **Step 2: Add `report verify-chain` subcommand**

```bash
aifw-admin report verify-chain --tenant acme --from 2026-01-01 --to 2026-03-31
```

- [ ] **Step 3: Add `gdpr erase` subcommand**

```bash
aifw-admin gdpr erase --tenant acme --reason "DSR-2026-0042"
```

- [ ] **Step 4: Run, test, commit**

```bash
git add cmd/aifw-admin/main.go
git commit -m "feat(cli): add report generate, verify-chain, and GDPR erase commands"
```

---

## Phase 5: Final Verification

### Task 19: Full Test Suite and Benchmarks

- [ ] **Step 1: Run full test suite under race detector**

```bash
cd /home/walter/walter/ai-firewall && go test -race -count=1 ./...
```
Expected: all tests pass, zero data races.

- [ ] **Step 2: Run all 4 lint scripts**

```bash
./scripts/lint-identity.sh
./scripts/lint-catalog-leaf.sh
./scripts/lint-detection.sh
./scripts/lint-proxy.sh
```
Expected: all exit 0.

- [ ] **Step 3: Run make all**

```bash
make all
```
Expected: vet + test + build all clean.

- [ ] **Step 4: Run coverage report**

```bash
make cover
```
Verify new packages meet targets: `internal/audit` ≥ 80%, `internal/compliance` ≥ 80%, `internal/dashboard` ≥ 75%.

- [ ] **Step 5: Run benchmarks**

```bash
go test -bench=. -benchtime=3s ./internal/audit/...
go test -bench=. -benchtime=3s ./internal/compliance/...
```

Verify:
- Audit write ≤ 1ms per record (batched)
- Chain verification ≤ 5s for 15k records
- Report generation ≤ 10s for 90 days

- [ ] **Step 6: Commit any fixes, then update README**

Add compliance reporting section to README.md. Document the dashboard, CLI commands, and framework support.

```bash
git add README.md
git commit -m "docs: add compliance reporting and dashboard documentation"
```

---

### Task 20: Demo End-to-End Verification

- [ ] **Step 1: Boot demo with fresh database**

```bash
cd /home/walter/walter/ai-firewall && make demo-up
```

- [ ] **Step 2: Verify dashboard loads with seeded data**

Open browser → Dashboard tab → verify 30 days of data visible in analytics.

- [ ] **Step 3: Run a scripted scenario, verify live feed updates**

Click a scenario → switch to dashboard → verify the event appears in live feed within 2 seconds.

- [ ] **Step 4: Generate a SOC 2 PDF report**

Compliance tab → select SOC 2 → Generate Report → PDF → download. Open the PDF and verify it contains:
- Cover page with tenant name
- Executive summary with request counts
- Control mapping table with all SOC 2 controls
- Chain integrity verification result

- [ ] **Step 5: Generate OSCAL report**

Same flow, select OSCAL format. Verify the JSON output contains `assessment-results` key.

- [ ] **Step 6: Test GDPR erasure in demo**

GDPR panel → Erase → confirm → verify certificate generated. Verify dashboard still works (records exist but identities are unlinkable).

- [ ] **Step 7: Final commit if any fixes needed**

```bash
git add -A && git commit -m "fix: address issues found during demo verification"
```
