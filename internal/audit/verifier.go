package audit

import (
	"bytes"
	"errors"
)

// VerifyResult holds the outcome of a chain verification pass.
type VerifyResult struct {
	OK          bool
	BrokenAtID  string
	FailureKind ChainFailureKind
	HashVersion int
	Expected    []byte
	Got         []byte
}

// Verifier checks hash-chain integrity for a slice of Records.
type Verifier struct{}

// OrderRecordsByChain reconstructs append order from PrevHash/ThisHash links.
// It accepts contiguous chain slices as well as time-window slices whose first
// record points to a previous record outside the slice.
func OrderRecordsByChain(records []Record) ([]Record, bool) {
	if len(records) <= 1 {
		return records, true
	}

	byThis := make(map[string]int, len(records))
	byPrev := make(map[string][]int, len(records))
	for i, r := range records {
		byThis[string(r.ThisHash)] = i
		byPrev[string(r.PrevHash)] = append(byPrev[string(r.PrevHash)], i)
	}

	starts := make([]int, 0, 1)
	for i, r := range records {
		if _, ok := byThis[string(r.PrevHash)]; !ok {
			starts = append(starts, i)
		}
	}
	if len(starts) != 1 {
		return records, false
	}

	ordered := make([]Record, 0, len(records))
	seen := make(map[int]bool, len(records))
	cur := starts[0]
	for {
		if seen[cur] {
			return records, false
		}
		seen[cur] = true
		ordered = append(ordered, records[cur])

		next := -1
		for _, idx := range byPrev[string(records[cur].ThisHash)] {
			if seen[idx] {
				continue
			}
			if next != -1 {
				return records, false
			}
			next = idx
		}
		if next == -1 {
			break
		}
		cur = next
	}
	if len(ordered) != len(records) {
		return records, false
	}
	return ordered, true
}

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
					BrokenAtID:  r.ID,
					FailureKind: ChainFailureDisconnected,
					HashVersion: r.EffectiveHashVersion(),
					Expected:    prev,
					Got:         r.PrevHash,
				}
			}
		}

		// Recompute hash and compare to stored value.
		computed, err := r.ComputeHash()
		if err != nil {
			kind := ChainFailureHashingError
			if errors.Is(err, ErrUnsupportedHashVersion) {
				kind = ChainFailureUnsupportedHashVersion
			}
			return VerifyResult{BrokenAtID: r.ID, FailureKind: kind, HashVersion: r.EffectiveHashVersion()}
		}
		if !bytes.Equal(computed, r.ThisHash) {
			return VerifyResult{
				BrokenAtID:  r.ID,
				FailureKind: ChainFailureContentHashMismatch,
				HashVersion: r.EffectiveHashVersion(),
				Expected:    computed,
				Got:         r.ThisHash,
			}
		}
	}
	return VerifyResult{OK: true}
}
