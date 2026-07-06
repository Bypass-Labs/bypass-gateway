package audit

import (
	"testing"
	"time"
)

// TestWriter_DoesNotMutateCallerRecord asserts the writer computes hashes on its
// own copy and never mutates the caller's *Record. Callers pass the same record
// by value to AuditFeed.Notify concurrently, so mutating it here is a data race.
// Before the copy-at-Write fix, the caller's record had Ts truncated and
// ThisHash assigned by the background goroutine.
func TestWriter_DoesNotMutateCallerRecord(t *testing.T) {
	store := newMockStore()
	w := NewWriter(store, WriterConfig{FlushInterval: 20 * time.Millisecond, FlushSize: 100, BufferSize: 16})
	w.Start()
	defer w.Stop()

	rec := makeRecord("r1", "tenantA")
	origTs := rec.Ts
	w.Write(rec)

	waitFor(t, func() bool { return len(store.captured()) == 1 }, 500*time.Millisecond)

	// The writer must have hashed its own copy (the persisted record is chained).
	if len(store.captured()[0].ThisHash) != 32 {
		t.Fatalf("persisted record missing 32-byte hash")
	}
	// The caller's record must be untouched.
	if rec.ThisHash != nil {
		t.Errorf("writer mutated caller's record: ThisHash was set")
	}
	if !rec.Ts.Equal(origTs) {
		t.Errorf("writer mutated caller's record: Ts changed %v -> %v", origTs, rec.Ts)
	}
}
