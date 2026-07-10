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

// RecordQuerier is the paginated read contract required by ScanChain.
type RecordQuerier interface {
	QueryRecords(context.Context, RecordQuery) ([]Record, int, error)
}

// ChainScanResult describes a complete paginated verification pass.
type ChainScanResult struct {
	Total      int
	Scanned    int
	OK         bool
	BrokenAtID string
	Message    string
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

	markBroken := func(id, message string) {
		if result.OK {
			result.OK = false
			result.BrokenAtID = id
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
			if record.Tenant != q.Tenant {
				markBroken(record.ID, fmt.Sprintf("Record %s belongs to a different tenant", record.ID))
			}
			if _, exists := seenIDs[record.ID]; exists {
				return ChainScanResult{}, fmt.Errorf("%w: duplicate record %s", ErrChainScanChanged, record.ID)
			}
			seenIDs[record.ID] = struct{}{}
			result.Scanned++

			if len(record.ThisHash) != 32 || (len(record.PrevHash) != 0 && len(record.PrevHash) != 32) {
				markBroken(record.ID, fmt.Sprintf("Invalid hash length at record %s", record.ID))
			} else {
				computed, hashErr := record.ComputeHash()
				if hashErr != nil {
					markBroken(record.ID, fmt.Sprintf("Could not hash record %s", record.ID))
				} else if !bytes.Equal(computed, record.ThisHash) {
					markBroken(record.ID, fmt.Sprintf("Chain broken at record %s", record.ID))
				}
			}

			thisKey := string(record.ThisHash)
			if _, exists := nodes[thisKey]; exists {
				markBroken(record.ID, fmt.Sprintf("Duplicate chain hash at record %s", record.ID))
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
		markBroken(result.BrokenAtID, "Chain contains duplicate or invalid hashes")
		return result, nil
	}

	children := make(map[string]string, len(nodes))
	starts := make([]string, 0, 1)
	for thisKey, node := range nodes {
		if prior, exists := children[node.prev]; exists && prior != thisKey {
			markBroken(node.id, fmt.Sprintf("Chain branches at record %s", node.id))
		} else {
			children[node.prev] = thisKey
		}
		if _, linked := nodes[node.prev]; !linked {
			starts = append(starts, thisKey)
		}
	}
	if len(starts) != 1 {
		markBroken("", "Chain has a cycle or disconnected segments")
		return result, nil
	}
	start := starts[0]
	if requireGenesis && nodes[start].prev != "" {
		markBroken(nodes[start].id, "Chain does not start at the tenant genesis record")
		return result, nil
	}

	visited := make(map[string]struct{}, len(nodes))
	current := start
	for {
		if _, exists := visited[current]; exists {
			markBroken(nodes[current].id, "Chain contains a cycle")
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
		markBroken("", "Chain has disconnected records")
		return result, nil
	}

	if result.OK {
		result.Message = fmt.Sprintf("All %d records verified", expectedTotal)
	}
	return result, nil
}
