package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

const DefaultChainScanPageSize = 5000

var (
	ErrInvalidChainScanQuery = errors.New("invalid audit chain scan query")
	ErrChainScanChanged      = errors.New("audit records changed during chain scan")
)

// ChainFailureKind is a stable, non-sensitive category for a verification
// failure. Callers can localize and act on the category without parsing an
// English diagnostic string.
type ChainFailureKind string

const (
	ChainFailureNone                   ChainFailureKind = ""
	ChainFailureWrongTenant            ChainFailureKind = "wrong_tenant"
	ChainFailureInvalidHashLength      ChainFailureKind = "invalid_hash_length"
	ChainFailureUnsupportedHashVersion ChainFailureKind = "unsupported_hash_version"
	ChainFailureHashingError           ChainFailureKind = "hashing_error"
	ChainFailureContentHashMismatch    ChainFailureKind = "content_hash_mismatch"
	ChainFailureLegacyCanonicalization ChainFailureKind = "legacy_canonicalization_mismatch"
	ChainFailureDuplicateHash          ChainFailureKind = "duplicate_hash"
	ChainFailureBranch                 ChainFailureKind = "branch"
	ChainFailureDisconnected           ChainFailureKind = "disconnected"
	ChainFailureMissingGenesis         ChainFailureKind = "missing_genesis"
	ChainFailureCycle                  ChainFailureKind = "cycle"
)

// RecordQuerier is the paginated read contract required by ScanChain.
type RecordQuerier interface {
	QueryRecords(context.Context, RecordQuery) ([]Record, int, error)
}

// ChainScanResult describes a complete paginated verification pass.
type ChainScanResult struct {
	Total       int
	Scanned     int
	OK          bool
	BrokenAtID  string
	FailureKind ChainFailureKind
	HashVersion int
	Message     string
}

type chainScanNode struct {
	id   string
	prev string
}

// ScanChain verifies every record in a tenant/time window without retaining
// full record bodies. The callback is invoked once for each unique record and
// can accumulate report evidence while the scan is in progress.
func ScanChain(
	ctx context.Context,
	store RecordQuerier,
	q RecordQuery,
	pageSize int,
	visit func(Record),
) (ChainScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if store == nil || q.Tenant == "" || q.Verdict != "" || q.Role != "" || q.Search != "" {
		return ChainScanResult{}, ErrInvalidChainScanQuery
	}
	if pageSize <= 0 {
		pageSize = DefaultChainScanPageSize
	}

	requireGenesis := q.From.IsZero()
	if q.To.IsZero() {
		// Freeze an otherwise open-ended window so records appended after this
		// point cannot shift offset-based pagination.
		q.To = time.Now().UTC()
	}
	q.Limit = pageSize
	q.Offset = 0

	result := ChainScanResult{OK: true}
	seenIDs := make(map[string]struct{})
	nodes := make(map[string]chainScanNode)
	expectedTotal := -1

	markBroken := func(id string, kind ChainFailureKind, hashVersion int, message string) {
		if result.OK {
			result.OK = false
			result.BrokenAtID = id
			result.FailureKind = kind
			result.HashVersion = hashVersion
			result.Message = message
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return ChainScanResult{}, err
		}
		page, total, err := store.QueryRecords(ctx, q)
		if err != nil {
			return ChainScanResult{}, err
		}
		if expectedTotal == -1 {
			expectedTotal = total
			result.Total = total
		} else if total != expectedTotal {
			return ChainScanResult{}, fmt.Errorf("%w: total changed from %d to %d", ErrChainScanChanged, expectedTotal, total)
		}

		if len(page) == 0 {
			if result.Scanned != expectedTotal {
				return ChainScanResult{}, fmt.Errorf("%w: fetched %d of %d records", ErrChainScanChanged, result.Scanned, expectedTotal)
			}
			break
		}
		if result.Scanned+len(page) > expectedTotal {
			return ChainScanResult{}, fmt.Errorf("%w: page exceeds reported total", ErrChainScanChanged)
		}

		for i := range page {
			record := page[i]
			hashVersion := record.EffectiveHashVersion()
			if record.Tenant != q.Tenant {
				markBroken(record.ID, ChainFailureWrongTenant, hashVersion, fmt.Sprintf("Record %s belongs to a different tenant", record.ID))
			}
			if _, exists := seenIDs[record.ID]; exists {
				return ChainScanResult{}, fmt.Errorf("%w: duplicate record %s", ErrChainScanChanged, record.ID)
			}
			seenIDs[record.ID] = struct{}{}
			result.Scanned++

			if len(record.ThisHash) != 32 || (len(record.PrevHash) != 0 && len(record.PrevHash) != 32) {
				markBroken(record.ID, ChainFailureInvalidHashLength, hashVersion, fmt.Sprintf("Record %s has an invalid stored hash length", record.ID))
			} else {
				computed, hashErr := record.ComputeHash()
				if hashErr != nil {
					kind := ChainFailureHashingError
					message := fmt.Sprintf("Could not reproduce the stored hash for record %s", record.ID)
					if errors.Is(hashErr, ErrUnsupportedHashVersion) {
						kind = ChainFailureUnsupportedHashVersion
						message = fmt.Sprintf("Record %s uses unsupported hash format v%d", record.ID, hashVersion)
					}
					markBroken(record.ID, kind, hashVersion, message)
				} else if !bytes.Equal(computed, record.ThisHash) {
					kind := ChainFailureContentHashMismatch
					message := fmt.Sprintf("Stored content hash does not match record %s (hash format v%d)", record.ID, hashVersion)
					if diagnostic := DiagnoseRecord(record, true, 0); diagnostic.FailureKind == ChainFailureLegacyCanonicalization {
						kind = diagnostic.FailureKind
						message = diagnostic.Summary
					}
					markBroken(record.ID, kind, hashVersion, message)
				}
			}

			thisKey := string(record.ThisHash)
			if _, exists := nodes[thisKey]; exists {
				markBroken(record.ID, ChainFailureDuplicateHash, hashVersion, fmt.Sprintf("Record %s duplicates an existing chain hash", record.ID))
			} else {
				nodes[thisKey] = chainScanNode{id: record.ID, prev: string(record.PrevHash)}
			}
			if visit != nil {
				visit(record)
			}
		}

		q.Offset = result.Scanned
	}

	if expectedTotal <= 0 {
		result.Message = "No audit records available for chain verification"
		return result, nil
	}
	if result.Scanned != expectedTotal || len(seenIDs) != expectedTotal {
		return ChainScanResult{}, fmt.Errorf("%w: fetched %d of %d unique records", ErrChainScanChanged, len(seenIDs), expectedTotal)
	}
	if len(nodes) != expectedTotal {
		markBroken(result.BrokenAtID, ChainFailureDuplicateHash, result.HashVersion, "Chain contains duplicate or invalid hashes")
		return result, nil
	}

	children := make(map[string]string, len(nodes))
	starts := make([]string, 0, 1)
	for thisKey, node := range nodes {
		if prior, exists := children[node.prev]; exists && prior != thisKey {
			markBroken(node.id, ChainFailureBranch, 0, fmt.Sprintf("Chain branches at record %s", node.id))
		} else {
			children[node.prev] = thisKey
		}
		if _, linked := nodes[node.prev]; !linked {
			starts = append(starts, thisKey)
		}
	}
	if len(starts) != 1 {
		markBroken("", ChainFailureDisconnected, 0, "Chain has a cycle or disconnected segments")
		return result, nil
	}
	start := starts[0]
	if requireGenesis && nodes[start].prev != "" {
		markBroken(nodes[start].id, ChainFailureMissingGenesis, 0, "Chain does not start at the tenant genesis record")
		return result, nil
	}

	visited := make(map[string]struct{}, len(nodes))
	current := start
	for {
		if _, exists := visited[current]; exists {
			markBroken(nodes[current].id, ChainFailureCycle, 0, "Chain contains a cycle")
			return result, nil
		}
		visited[current] = struct{}{}
		next, exists := children[current]
		if !exists {
			break
		}
		current = next
	}
	if len(visited) != expectedTotal {
		markBroken("", ChainFailureDisconnected, 0, "Chain has disconnected records")
		return result, nil
	}

	if result.OK {
		result.Message = fmt.Sprintf("All %d records verified", expectedTotal)
	}
	return result, nil
}
