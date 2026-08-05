package audit

import (
	"fmt"
	"testing"
	"time"
)

// buildChain creates n correctly-chained records for the given tenant.
func buildChain(n int, tenant string) []Record {
	records := make([]Record, n)
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	for i := 0; i < n; i++ {
		r := Record{
			ID:            fmt.Sprintf("rec-%d", i),
			Ts:            base.Add(time.Duration(i) * time.Second),
			Tenant:        tenant,
			Verdict:       "allow",
			VerdictSource: "policy",
		}
		if i > 0 {
			r.PrevHash = records[i-1].ThisHash
		}
		h, err := r.ComputeHash()
		if err != nil {
			panic(fmt.Sprintf("buildChain: ComputeHash failed at %d: %v", i, err))
		}
		r.ThisHash = h
		records[i] = r
	}
	return records
}

func TestVerifier_ValidChain(t *testing.T) {
	records := buildChain(5, "acme")
	v := &Verifier{}
	result := v.Verify(records)
	if !result.OK {
		t.Fatalf("expected OK, broken at %q", result.BrokenAtID)
	}
}

func TestOrderRecordsByChain_ReconstructsAppendOrder(t *testing.T) {
	records := buildChain(5, "acme")
	shuffled := []Record{records[3], records[1], records[4], records[0], records[2]}

	ordered, ok := OrderRecordsByChain(shuffled)
	if !ok {
		t.Fatal("expected chain order reconstruction to succeed")
	}
	for i := range records {
		if ordered[i].ID != records[i].ID {
			t.Fatalf("ordered[%d]: got %q, want %q", i, ordered[i].ID, records[i].ID)
		}
	}
	if result := (&Verifier{}).Verify(ordered); !result.OK {
		t.Fatalf("expected reconstructed chain to verify, broken at %q", result.BrokenAtID)
	}
}

func TestVerifier_TamperedRecord(t *testing.T) {
	records := buildChain(5, "acme")
	// Tamper record[2] verdict without recomputing hash
	records[2].Verdict = "deny"

	v := &Verifier{}
	result := v.Verify(records)
	if result.OK {
		t.Fatal("expected broken chain, got OK")
	}
	if result.BrokenAtID != records[2].ID {
		t.Fatalf("expected broken at %q, got %q", records[2].ID, result.BrokenAtID)
	}
	if result.FailureKind != ChainFailureContentHashMismatch || result.HashVersion != CurrentHashVersion {
		t.Fatalf("unexpected failure detail: %+v", result)
	}
}

func TestVerifier_BrokenLink(t *testing.T) {
	records := buildChain(5, "acme")
	// Break the PrevHash link at record[3]
	records[3].PrevHash = make([]byte, 32) // zero bytes, wrong

	v := &Verifier{}
	result := v.Verify(records)
	if result.OK {
		t.Fatal("expected broken chain, got OK")
	}
	if result.BrokenAtID != records[3].ID {
		t.Fatalf("expected broken at %q, got %q", records[3].ID, result.BrokenAtID)
	}
	if result.FailureKind != ChainFailureDisconnected {
		t.Fatalf("failure kind = %q, want %q", result.FailureKind, ChainFailureDisconnected)
	}
}

func TestVerifier_EmptyChain(t *testing.T) {
	v := &Verifier{}
	result := v.Verify(nil)
	if !result.OK {
		t.Fatal("expected OK for empty chain")
	}
}

func TestVerifier_SingleRecord(t *testing.T) {
	records := buildChain(1, "acme")
	v := &Verifier{}
	result := v.Verify(records)
	if !result.OK {
		t.Fatalf("expected OK for single record, broken at %q", result.BrokenAtID)
	}
}
