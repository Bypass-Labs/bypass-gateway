package rules

import (
	"bytes"
	"context"
	"sort"
)

// engineImpl is the concrete Engine backed by a RuleSet.
type engineImpl struct {
	rs *RuleSet
}

// NewEngine returns an Engine wrapping the given RuleSet.
func NewEngine(rs *RuleSet) Engine {
	return &engineImpl{rs: rs}
}

func (e *engineImpl) Version() string { return e.rs.Version }

// Match runs every rule and combo against the normalized input in
// deterministic order. Input is expected to be pre-normalized and
// already lowercased.
func (e *engineImpl) Match(ctx context.Context, normalized []byte) []Match {
	if err := ctx.Err(); err != nil {
		return nil
	}
	var out []Match
	for _, r := range e.rs.Rules {
		loc := r.re.FindIndex(normalized)
		if loc == nil {
			continue
		}
		out = append(out, Match{
			RuleID:     r.ID,
			Category:   r.Category,
			Severity:   r.Severity,
			Span:       [2]int{loc[0], loc[1]},
			FailClosed: r.FailClosed,
			Priority:   r.Priority,
		})
	}
	for _, c := range e.rs.Combos {
		allPresent := true
		minStart, maxEnd := -1, -1
		for _, needle := range c.All {
			idx := bytes.Index(normalized, []byte(needle))
			if idx < 0 {
				allPresent = false
				break
			}
			end := idx + len(needle)
			if minStart < 0 || idx < minStart {
				minStart = idx
			}
			if end > maxEnd {
				maxEnd = end
			}
		}
		if allPresent {
			out = append(out, Match{
				RuleID:     c.ID,
				Category:   c.Category,
				Severity:   c.Severity,
				Span:       [2]int{minStart, maxEnd},
				FailClosed: c.FailClosed,
				Priority:   c.Priority,
			})
		}
	}
	// Sort by priority (lower = higher priority) so downstream conflict
	// resolution can treat the first match as the winner. Stable to preserve
	// deterministic load order among equal priorities. The scorer aggregates
	// order-independently, so this never changes a verdict — it only orders
	// evidence and enables priority-based action resolution upstream.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}
