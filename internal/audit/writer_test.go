package audit

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// mockAuditStore captures inserted records for assertion in tests.
type mockAuditStore struct {
	mu       sync.Mutex
	records  []Record
	lastHash map[string][]byte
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
		ID:     id,
		Tenant: tenant,
		Ts:     time.Now(),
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

// TestWriter_ChainHeadNotAdvancedOnFailure verifies that a failed InsertBatch
// does not advance the in-memory chain head, so the subsequent successful
// batch produces a chain that Verifier accepts (no orphaned PrevHash).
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

	// Second batch: InsertBatch succeeds this time.
	w.Write(makeRecord("r3", "tenantD"))
	w.Write(makeRecord("r4", "tenantD"))

	w.Stop() // drain & flush

	recs := store.captured()
	if len(recs) != 2 {
		t.Fatalf("expected 2 persisted records after successful batch, got %d", len(recs))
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
		FlushInterval: 10 * time.Second,
		FlushSize:     100,
		BufferSize:    1, // tiny buffer so we can overflow it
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
