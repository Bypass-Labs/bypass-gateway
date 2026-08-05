package audit

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

type scanTestStore struct {
	records   []Record
	totalBump int
	calls     int
}

func (s *scanTestStore) QueryRecords(_ context.Context, q RecordQuery) ([]Record, int, error) {
	s.calls++
	total := len(s.records)
	if s.totalBump != 0 && s.calls > 1 {
		total += s.totalBump
	}
	if q.Offset >= len(s.records) {
		return nil, total, nil
	}
	end := q.Offset + q.Limit
	if end > len(s.records) {
		end = len(s.records)
	}
	return append([]Record(nil), s.records[q.Offset:end]...), total, nil
}

func TestScanChainVerifiesEveryPageInLinkOrder(t *testing.T) {
	records := buildChain(9, "acme")
	shuffled := []Record{
		records[7], records[1], records[5], records[3], records[8],
		records[0], records[6], records[2], records[4],
	}
	store := &scanTestStore{records: shuffled}
	visited := make(map[string]int)

	result, err := ScanChain(context.Background(), store, RecordQuery{Tenant: "acme"}, 2, func(r Record) {
		visited[r.ID]++
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Scanned != len(records) || result.Total != len(records) {
		t.Fatalf("unexpected result: %+v", result)
	}
	for _, record := range records {
		if visited[record.ID] != 1 {
			t.Fatalf("record %s visited %d times", record.ID, visited[record.ID])
		}
	}
	if store.calls < 5 {
		t.Fatalf("expected pagination, got %d calls", store.calls)
	}
}

func TestScanChainRejectsTamperedContent(t *testing.T) {
	records := buildChain(5, "acme")
	records[3].Role = "tampered"

	result, err := ScanChain(context.Background(), &scanTestStore{records: records}, RecordQuery{Tenant: "acme"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK || result.BrokenAtID != records[3].ID || result.FailureKind != ChainFailureContentHashMismatch {
		t.Fatalf("tampered chain accepted: %+v", result)
	}
	if result.HashVersion != CurrentHashVersion {
		t.Fatalf("reported hash version = %d, want %d", result.HashVersion, CurrentHashVersion)
	}
}

func TestScanChainVerifiesMixedHashVersions(t *testing.T) {
	records := buildChain(4, "acme")
	for i := range records {
		if i < 2 {
			records[i].HashVersion = LegacyHashVersion
		} else {
			records[i].HashVersion = CurrentHashVersion
		}
		if i > 0 {
			records[i].PrevHash = records[i-1].ThisHash
		}
		records[i].ThisHash = mustRecordHash(t, records[i])
	}

	result, err := ScanChain(context.Background(), &scanTestStore{records: records}, RecordQuery{Tenant: "acme"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("mixed version chain rejected: %+v", result)
	}
}

func TestScanChainReportsUnsupportedHashVersion(t *testing.T) {
	records := buildChain(1, "acme")
	records[0].HashVersion = 99

	result, err := ScanChain(context.Background(), &scanTestStore{records: records}, RecordQuery{Tenant: "acme"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK || result.FailureKind != ChainFailureUnsupportedHashVersion || result.HashVersion != 99 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestScanChainRejectsFork(t *testing.T) {
	records := buildChain(5, "acme")
	records[3].PrevHash = append([]byte(nil), records[1].ThisHash...)
	records[3].ThisHash = mustRecordHash(t, records[3])

	result, err := ScanChain(context.Background(), &scanTestStore{records: records}, RecordQuery{Tenant: "acme"}, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK {
		t.Fatalf("forked chain accepted: %+v", result)
	}
}

func TestScanChainWindowMayStartOutsideSelection(t *testing.T) {
	records := buildChain(5, "acme")[2:]
	store := &scanTestStore{records: records}

	window, err := ScanChain(context.Background(), store, RecordQuery{
		Tenant: "acme",
		From:   time.Date(2024, 1, 1, 0, 0, 1, 0, time.UTC),
		To:     time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC),
	}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !window.OK {
		t.Fatalf("contiguous window rejected: %+v", window)
	}

	full, err := ScanChain(context.Background(), &scanTestStore{records: records}, RecordQuery{Tenant: "acme"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if full.OK {
		t.Fatalf("full scan accepted a missing genesis: %+v", full)
	}
}

func TestScanChainDetectsChangingPagination(t *testing.T) {
	store := &scanTestStore{records: buildChain(5, "acme"), totalBump: 1}
	_, err := ScanChain(context.Background(), store, RecordQuery{Tenant: "acme"}, 2, nil)
	if !errors.Is(err, ErrChainScanChanged) {
		t.Fatalf("error = %v, want ErrChainScanChanged", err)
	}
}

func TestScanChainRejectsFilteredOrTenantlessQuery(t *testing.T) {
	store := &scanTestStore{}
	for _, q := range []RecordQuery{
		{},
		{Tenant: "acme", Verdict: "block"},
		{Tenant: "acme", Role: "admin"},
		{Tenant: "acme", Search: "injection"},
	} {
		if _, err := ScanChain(context.Background(), store, q, 2, nil); !errors.Is(err, ErrInvalidChainScanQuery) {
			t.Fatalf("query %+v: error = %v", q, err)
		}
	}
}

func TestScanChainEmptyWindow(t *testing.T) {
	result, err := ScanChain(context.Background(), &scanTestStore{}, RecordQuery{Tenant: "acme"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Total != 0 || result.Message == "" {
		t.Fatalf("unexpected empty result: %+v", result)
	}
}

func mustRecordHash(t *testing.T, record Record) []byte {
	t.Helper()
	hash, err := record.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash(%s): %v", record.ID, err)
	}
	if len(hash) != 32 {
		t.Fatalf("ComputeHash(%s) returned %d bytes", record.ID, len(hash))
	}
	return hash
}

func ExampleScanChain() {
	store := &scanTestStore{records: buildChain(3, "acme")}
	result, _ := ScanChain(context.Background(), store, RecordQuery{Tenant: "acme"}, 2, nil)
	fmt.Println(result.OK, result.Scanned)
	// Output: true 3
}
