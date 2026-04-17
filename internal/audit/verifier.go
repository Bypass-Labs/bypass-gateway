package audit

import "bytes"

// VerifyResult holds the outcome of a chain verification pass.
type VerifyResult struct {
	OK         bool
	BrokenAtID string
	Expected   []byte
	Got        []byte
}

// Verifier checks hash-chain integrity for a slice of Records.
type Verifier struct{}

// Verify walks records in order and checks two invariants for each record i>0:
//  1. record[i].PrevHash == record[i-1].ThisHash
//  2. ComputeHash(record[i]) == record[i].ThisHash
//
// Returns OK=true when all invariants hold or the slice is empty.
// Returns the first broken record on failure.
func (v *Verifier) Verify(records []Record) VerifyResult {
	for i, r := range records {
		// Check backward link.
		if i > 0 {
			prev := records[i-1].ThisHash
			if !bytes.Equal(r.PrevHash, prev) {
				return VerifyResult{
					BrokenAtID: r.ID,
					Expected:   prev,
					Got:        r.PrevHash,
				}
			}
		}

		// Recompute hash and compare to stored value.
		computed, err := r.ComputeHash()
		if err != nil {
			return VerifyResult{BrokenAtID: r.ID}
		}
		if !bytes.Equal(computed, r.ThisHash) {
			return VerifyResult{
				BrokenAtID: r.ID,
				Expected:   computed,
				Got:        r.ThisHash,
			}
		}
	}
	return VerifyResult{OK: true}
}
