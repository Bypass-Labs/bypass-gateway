package audit

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mockAuditStore captures inserted records for assertion in tests.
type mockAuditStore struct {
	mu       sync.Mutex
	records  []Record
	lastHash map[string][]byte
}

type canonicalMockStore struct {
	*mockAuditStore
	mu        sync.Mutex
	committed map[string]Record
}

func newCanonicalMockStore() *canonicalMockStore {
	return &canonicalMockStore{
		mockAuditStore: newMockStore(),
		committed:      make(map[string]Record),
	}
}

func (s *canonicalMockStore) insertCanonicalBatch(_ context.Context, records []Record) (canonicalBatchResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := canonicalBatchResult{heads: make(map[string][]byte)}
	for _, record := range records {
		if existing, ok := s.committed[record.ID]; ok {
			result.heads[record.Tenant] = append([]byte(nil), existing.ThisHash...)
			continue
		}
		record.PrevHash = []byte("canonical-prev")
		record.ThisHash = []byte("canonical-hash-" + record.ID)
		s.committed[record.ID] = record
		result.inserted = append(result.inserted, record)
		result.heads[record.Tenant] = append([]byte(nil), record.ThisHash...)
	}
	return result, nil
}

func newMockStore() *mockAuditStore {
	return &mockAuditStore{lastHash: make(map[string][]byte)}
}

func (m *mockAuditStore) InsertBatch(_ context.Context, records []Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, records...)
	return nil
}

func (m *mockAuditStore) LastHash(_ context.Context, tenant string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastHash[tenant], nil
}

func (m *mockAuditStore) captured() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Record, len(m.records))
	copy(out, m.records)
	return out
}

func waitFor(t *testing.T, condition func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}

func makeRecord(id, tenant string) *Record {
	return &Record{
		ID:           id,
		Tenant:       tenant,
		Ts:           time.Now(),
		IdentityHMAC: make([]byte, 32),
	}
}

func TestWriter_RejectsInvalidRecordBeforeItCanPoisonBatch(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: 5 * time.Millisecond,
		FlushSize:     2,
		BufferSize:    4,
	})
	w.Start()

	invalid := makeRecord("invalid", "tenantA")
	invalid.IdentityHMAC = nil
	if err := w.Enqueue(context.Background(), invalid); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("invalid enqueue error = %v, want ErrInvalidRecord", err)
	}
	if err := w.Enqueue(context.Background(), makeRecord("valid", "tenantA")); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool { return len(store.captured()) == 1 }, 500*time.Millisecond)
	if err := w.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := store.captured()[0].ID; got != "valid" {
		t.Fatalf("persisted record = %q, want valid", got)
	}
}

func TestWriter_SingleRecord(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: 50 * time.Millisecond,
		FlushSize:     100,
		BufferSize:    16,
	})
	w.Start()
	defer w.Stop()

	w.Write(makeRecord("r1", "tenantA"))

	waitFor(t, func() bool {
		recs := store.captured()
		return len(recs) == 1
	}, 500*time.Millisecond)

	recs := store.captured()
	if len(recs[0].ThisHash) != 32 {
		t.Fatalf("expected 32-byte ThisHash, got %d bytes", len(recs[0].ThisHash))
	}
}

func TestWriter_ChainLinks(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: 50 * time.Millisecond,
		FlushSize:     100,
		BufferSize:    16,
	})
	w.Start()
	defer w.Stop()

	w.Write(makeRecord("r1", "tenantA"))
	w.Write(makeRecord("r2", "tenantA"))

	waitFor(t, func() bool {
		return len(store.captured()) >= 2
	}, 500*time.Millisecond)

	recs := store.captured()
	if len(recs) < 2 {
		t.Fatalf("expected at least 2 records, got %d", len(recs))
	}
	if !bytes.Equal(recs[1].PrevHash, recs[0].ThisHash) {
		t.Errorf("chain broken: record[1].PrevHash != record[0].ThisHash")
	}
}

func TestWriter_FlushOnStop(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: 10 * time.Second, // long interval — should not auto-flush
		FlushSize:     100,
		BufferSize:    16,
	})
	w.Start()

	w.Write(makeRecord("r1", "tenantB"))
	w.Stop() // must flush remaining before returning

	recs := store.captured()
	if len(recs) != 1 {
		t.Fatalf("expected 1 record after Stop(), got %d", len(recs))
	}
	if len(recs[0].ThisHash) != 32 {
		t.Fatalf("expected 32-byte ThisHash, got %d bytes", len(recs[0].ThisHash))
	}
}

func TestWriter_FlushOnSize(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: 10 * time.Second, // long interval — flush only on size
		FlushSize:     3,
		BufferSize:    16,
	})
	w.Start()
	defer w.Stop()

	w.Write(makeRecord("r1", "tenantC"))
	w.Write(makeRecord("r2", "tenantC"))
	w.Write(makeRecord("r3", "tenantC"))

	waitFor(t, func() bool {
		return len(store.captured()) >= 3
	}, 500*time.Millisecond)

	recs := store.captured()
	if len(recs) != 3 {
		t.Fatalf("expected 3 records after size flush, got %d", len(recs))
	}
}

// failOnceStore fails the first InsertBatch call, then succeeds.
type failOnceStore struct {
	mockAuditStore
	mu      sync.Mutex
	callNum int
}

type alwaysFailStore struct {
	mockAuditStore
	calls atomic.Int32
}

type gatedStore struct {
	mockAuditStore
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGatedStore() *gatedStore {
	return &gatedStore{
		mockAuditStore: mockAuditStore{lastHash: make(map[string][]byte)},
		started:        make(chan struct{}),
		release:        make(chan struct{}),
	}
}

func (s *gatedStore) InsertBatch(ctx context.Context, records []Record) error {
	s.once.Do(func() { close(s.started) })
	select {
	case <-s.release:
		return s.mockAuditStore.InsertBatch(ctx, records)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *alwaysFailStore) InsertBatch(context.Context, []Record) error {
	f.calls.Add(1)
	return errors.New("persistent store failure")
}

func (f *failOnceStore) InsertBatch(ctx context.Context, records []Record) error {
	f.mu.Lock()
	f.callNum++
	num := f.callNum
	f.mu.Unlock()
	if num == 1 {
		return errors.New("simulated store failure")
	}
	return f.mockAuditStore.InsertBatch(ctx, records)
}

// TestWriter_RetriesFailedBatchWithoutBreakingChain verifies that a transient
// InsertBatch failure retains the original records and retries the complete
// chain rather than silently losing the failed batch.
func TestWriter_ChainHeadNotAdvancedOnFailure(t *testing.T) {
	store := &failOnceStore{mockAuditStore: mockAuditStore{lastHash: make(map[string][]byte)}}
	w := NewWriter(store, WriterConfig{
		FlushInterval: 10 * time.Second, // manual flush via Stop only
		FlushSize:     2,                // flush on reaching 2 records
		BufferSize:    16,
	})
	w.Start()

	// First batch: will be rejected by the store (simulated failure).
	w.Write(makeRecord("r1", "tenantD"))
	w.Write(makeRecord("r2", "tenantD"))

	// Wait for the first flush attempt to finish (store should have 0 records
	// because InsertBatch returned an error).
	time.Sleep(100 * time.Millisecond)

	if got := len(store.captured()); got != 0 {
		t.Fatalf("expected 0 persisted records after failed batch, got %d", got)
	}

	// Adding another batch triggers a retry. The original failed records must
	// remain ahead of these new records in the chain.
	w.Write(makeRecord("r3", "tenantD"))
	w.Write(makeRecord("r4", "tenantD"))

	w.Stop() // drain & flush

	recs := store.captured()
	if len(recs) != 4 {
		t.Fatalf("expected all 4 records after retry, got %d", len(recs))
	}

	// The chain must be internally valid: PrevHash of first record must be nil/zeroes
	// (because the failed batch did NOT advance the head), and the two records must
	// link correctly.
	zeroes := make([]byte, 32)
	if !bytes.Equal(recs[0].PrevHash, zeroes) && len(recs[0].PrevHash) != 0 {
		t.Errorf("chain head was erroneously advanced: recs[0].PrevHash = %x (expected zeroes)", recs[0].PrevHash)
	}

	vr := (&Verifier{}).Verify(recs)
	if !vr.OK {
		t.Errorf("Verifier rejected chain: broken at %s, expected %x got %x",
			vr.BrokenAtID, vr.Expected, vr.Got)
	}
}

// TestWriter_DroppedCounter verifies the Dropped() counter increments when
// the write buffer is full.
func TestWriter_DroppedCounter(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval:  10 * time.Second,
		FlushSize:      100,
		BufferSize:     1, // tiny buffer so we can overflow it
		EnqueueTimeout: 5 * time.Millisecond,
	})
	// Do NOT start the writer — background goroutine would drain the channel.
	// We want to fill it without draining.

	// First write fills the buffer.
	w.Write(makeRecord("r1", "tenantE"))
	// Second write should overflow and increment Dropped.
	w.Write(makeRecord("r2", "tenantE"))

	if got := w.Dropped(); got != 1 {
		t.Errorf("expected Dropped()=1, got %d", got)
	}
}

func TestWriter_BackpressuresAndReportsFailedShutdown(t *testing.T) {
	store := &alwaysFailStore{mockAuditStore: mockAuditStore{lastHash: make(map[string][]byte)}}
	w := NewWriter(store, WriterConfig{
		FlushInterval:   5 * time.Millisecond,
		FlushSize:       1,
		BufferSize:      1,
		ShutdownTimeout: 40 * time.Millisecond,
	})
	w.Start()

	if err := w.Enqueue(context.Background(), makeRecord("r1", "tenantF")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return store.calls.Load() > 0 }, 500*time.Millisecond)
	if err := w.Enqueue(context.Background(), makeRecord("r2", "tenantF")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := w.Enqueue(ctx, makeRecord("r3", "tenantF")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third enqueue error = %v, want deadline exceeded backpressure", err)
	}

	if err := w.Stop(); err == nil || (!strings.Contains(err.Error(), "not persisted") && !errors.Is(err, context.DeadlineExceeded)) {
		t.Fatalf("Stop error = %v, want persistence/deadline error", err)
	}
}

func TestWriter_OnPersistRunsOnlyAfterSuccessfulInsert(t *testing.T) {
	store := &failOnceStore{mockAuditStore: mockAuditStore{lastHash: make(map[string][]byte)}}
	persisted := make(chan Record, 1)
	w := NewWriter(store, WriterConfig{
		FlushInterval: 5 * time.Millisecond,
		FlushSize:     1,
		BufferSize:    2,
		OnPersist:     func(r Record) { persisted <- r },
	})
	w.Start()
	if err := w.Enqueue(context.Background(), makeRecord("r1", "tenantG")); err != nil {
		t.Fatal(err)
	}

	select {
	case <-persisted:
		t.Fatal("OnPersist ran for failed insert")
	case <-time.After(2 * time.Millisecond):
	}
	select {
	case got := <-persisted:
		if got.ID != "r1" {
			t.Fatalf("persisted record = %q, want r1", got.ID)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OnPersist did not run after retry succeeded")
	}
	if err := w.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestWriter_OnPersistUsesCanonicalRowsAndSkipsIdempotentReplays(t *testing.T) {
	store := newCanonicalMockStore()
	persisted := make(chan Record, 2)
	w := NewWriter(store, WriterConfig{
		FlushInterval: time.Millisecond,
		FlushSize:     1,
		BufferSize:    2,
		OnPersist:     func(r Record) { persisted <- r },
	})
	w.Start()
	t.Cleanup(func() { _ = w.Stop() })

	record := makeRecord("canonical", "tenant-canonical")
	if err := w.EnqueueDurable(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	got := <-persisted
	if !bytes.Equal(got.PrevHash, []byte("canonical-prev")) ||
		!bytes.Equal(got.ThisHash, []byte("canonical-hash-canonical")) {
		t.Fatalf("published hashes = %q/%q, want canonical values", got.PrevHash, got.ThisHash)
	}

	if err := w.EnqueueDurable(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	select {
	case duplicate := <-persisted:
		t.Fatalf("idempotent replay was republished: %+v", duplicate)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestWriter_EnqueueDurableWaitsForStoreCommit(t *testing.T) {
	store := newGatedStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: time.Millisecond,
		FlushSize:     1,
		BufferSize:    2,
	})
	w.Start()
	t.Cleanup(func() { _ = w.Stop() })

	done := make(chan error, 1)
	go func() {
		done <- w.EnqueueDurable(context.Background(), makeRecord("durable", "tenantH"))
	}()
	select {
	case <-store.started:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("store insert did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("durable enqueue returned before commit: %v", err)
	case <-time.After(10 * time.Millisecond):
	}

	close(store.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("durable enqueue did not acknowledge commit")
	}
	if records := store.captured(); len(records) != 1 || records[0].ID != "durable" {
		t.Fatalf("persisted records = %+v", records)
	}
}

func TestWriter_EnqueueDurableTimeoutKeepsAdmittedRecord(t *testing.T) {
	store := newGatedStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: time.Millisecond,
		FlushSize:     1,
		BufferSize:    2,
	})
	w.Start()
	t.Cleanup(func() { _ = w.Stop() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	err := w.EnqueueDurable(ctx, makeRecord("eventual", "tenantI"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("durable enqueue error = %v, want deadline exceeded", err)
	}
	close(store.release)
	waitFor(t, func() bool { return len(store.captured()) == 1 }, 500*time.Millisecond)
	if got := store.captured()[0].ID; got != "eventual" {
		t.Fatalf("persisted record = %q, want eventual", got)
	}
}

func TestWriter_EnqueueBatchDurablePersistsCompleteChain(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{
		FlushInterval: time.Millisecond,
		FlushSize:     100,
		BufferSize:    8,
	})
	w.Start()
	t.Cleanup(func() { _ = w.Stop() })

	records := []*Record{
		makeRecord("batch-1", "tenantJ"),
		makeRecord("batch-2", "tenantJ"),
		makeRecord("batch-3", "tenantJ"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := w.EnqueueBatchDurable(ctx, records); err != nil {
		t.Fatal(err)
	}
	persisted := store.captured()
	if len(persisted) != len(records) {
		t.Fatalf("persisted records = %d, want %d", len(persisted), len(records))
	}
	if result := (&Verifier{}).Verify(persisted); !result.OK {
		t.Fatalf("persisted batch chain broken at %s", result.BrokenAtID)
	}
}
