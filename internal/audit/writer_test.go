package audit

import (
	"bytes"
	"context"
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
