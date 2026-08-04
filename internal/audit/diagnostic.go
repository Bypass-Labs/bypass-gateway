package audit

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// ChainRecordDiagnostic is a sanitized explanation of one audit chain node.
// It intentionally excludes canonical record contents, identity material,
// source IP material, and complete stored or computed hashes.
type ChainRecordDiagnostic struct {
	RecordID           string           `json:"record_id"`
	RecordedAt         time.Time        `json:"recorded_at"`
	HashVersion        int              `json:"hash_version"`
	Verified           bool             `json:"verified"`
	FailureKind        ChainFailureKind `json:"failure_kind,omitempty"`
	Summary            string           `json:"summary"`
	PredecessorFound   bool             `json:"predecessor_found"`
	SuccessorCount     int              `json:"successor_count"`
	CompatibilityMatch string           `json:"compatibility_match,omitempty"`
}

// DiagnoseRecord produces a non-sensitive explanation for one stored record.
// predecessorFound is ignored for a genesis record with no PrevHash.
func DiagnoseRecord(record Record, predecessorFound bool, successorCount int) ChainRecordDiagnostic {
	diagnostic := ChainRecordDiagnostic{
		RecordID:         record.ID,
		RecordedAt:       record.Ts,
		HashVersion:      record.EffectiveHashVersion(),
		PredecessorFound: len(record.PrevHash) == 0 || predecessorFound,
		SuccessorCount:   successorCount,
	}

	if len(record.ThisHash) != 32 || (len(record.PrevHash) != 0 && len(record.PrevHash) != 32) {
		diagnostic.FailureKind = ChainFailureInvalidHashLength
		diagnostic.Summary = "The record has an invalid stored hash length. Historical evidence was not modified."
		return diagnostic
	}

	computed, err := record.ComputeHash()
	if err != nil {
		if errors.Is(err, ErrUnsupportedHashVersion) {
			diagnostic.FailureKind = ChainFailureUnsupportedHashVersion
			diagnostic.Summary = fmt.Sprintf("Hash format v%d is not supported by this binary. Historical evidence was not modified.", diagnostic.HashVersion)
		} else {
			diagnostic.FailureKind = ChainFailureHashingError
			diagnostic.Summary = "The stored hash could not be reproduced. Historical evidence was not modified."
		}
		return diagnostic
	}
	if !bytes.Equal(computed, record.ThisHash) {
		diagnostic.FailureKind = ChainFailureContentHashMismatch
		diagnostic.Summary = fmt.Sprintf("The stored content hash does not match hash format v%d. Historical evidence was not modified.", diagnostic.HashVersion)

		// Structured rule outcomes were introduced after the original canonical
		// format. A match here identifies a known cross-version serialization
		// mismatch without treating the record as valid or rewriting it.
		if diagnostic.HashVersion == LegacyHashVersion && len(record.RuleOutcomes) > 0 {
			legacyWithoutOutcomes := record
			legacyWithoutOutcomes.RuleOutcomes = nil
			candidate, candidateErr := legacyWithoutOutcomes.ComputeHash()
			if candidateErr == nil && bytes.Equal(candidate, record.ThisHash) {
				diagnostic.FailureKind = ChainFailureLegacyCanonicalization
				diagnostic.CompatibilityMatch = "v1_without_rule_outcomes"
				diagnostic.Summary = "The stored hash matches the pre-rule-outcome v1 representation, but the row contains rule outcomes. The row and hash were produced from different schema representations; historical evidence was not modified."
			}
		}
		return diagnostic
	}

	if !diagnostic.PredecessorFound {
		diagnostic.FailureKind = ChainFailureDisconnected
		diagnostic.Summary = "The record's predecessor is missing from this tenant's chain. Historical evidence was not modified."
		return diagnostic
	}
	if successorCount > 1 {
		diagnostic.FailureKind = ChainFailureBranch
		diagnostic.Summary = "More than one record points to this record, so the tenant chain branches. Historical evidence was not modified."
		return diagnostic
	}

	diagnostic.Verified = true
	diagnostic.CompatibilityMatch = fmt.Sprintf("v%d", diagnostic.HashVersion)
	diagnostic.Summary = "The record content hash and local chain links are valid."
	return diagnostic
}
