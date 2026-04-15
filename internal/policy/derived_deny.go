package policy

import (
	"strings"

	"github.com/aifw/aifw/internal/catalog"
)

// computeDerivedToolDeny returns a set of catalog tool names that must be
// denied because the role denies some scope that the tool's
// catalog.Tool.TouchesScopes intersects.
//
// The comparison is pattern-level: a role scopeDeny pattern covers a catalog
// touches_scopes pattern iff, under a "wildcard interpolation" view, the
// role's pattern matches. To keep this simple and conservative we treat any
// ${...} interpolation in either pattern as a single-segment wildcard, then
// ask whether the role's deny pattern covers the catalog pattern.
func computeDerivedToolDeny(scopeDeny []*ScopePattern, cat *catalog.Catalog) map[string]struct{} {
	out := map[string]struct{}{}
	if len(scopeDeny) == 0 {
		return out
	}
	for i := range cat.Tools {
		t := &cat.Tools[i]
		for _, touched := range t.TouchesScopes {
			touchSegs := patternSegsForCoverage(touched)
			for _, dp := range scopeDeny {
				if patternCoversPattern(dp, touchSegs) {
					out[t.Name] = struct{}{}
					break
				}
			}
			if _, ok := out[t.Name]; ok {
				break
			}
		}
	}
	return out
}

// patternSegsForCoverage turns a raw pattern string into a list of
// "abstract" segments: a literal string or the wildcard marker ("*").
// ${...} interpolations become "*" (one-segment wildcards) for coverage
// purposes. This is intentionally coarser than runtime matching — it may
// flag more tools as derived-deny, which is the safe direction.
func patternSegsForCoverage(raw string) []string {
	segs := strings.Split(raw, ":")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		if s == "*" || (strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}")) {
			out = append(out, "*")
			continue
		}
		// Mixed literal/${...} segments: if any interp appears, treat the
		// whole segment as a wildcard-coverage proxy.
		if strings.Contains(s, "${") {
			out = append(out, "*")
			continue
		}
		out = append(out, s)
	}
	return out
}

// patternCoversPattern reports whether a role deny pattern (already parsed)
// covers a catalog touches_scopes abstract-segment sequence, under the
// wildcard-interpolation view.
func patternCoversPattern(dp *ScopePattern, touchSegs []string) bool {
	// Walk the pattern's segs against touchSegs segment-by-segment. Predicate
	// segments are skipped (they are identity-side, and we want a
	// structural cover check). Literal vs literal → string equal. Wildcard
	// vs anything → match. Interp/mixed → treat as wildcard (we don't know
	// the identity's values at compile time).
	segs := dp.segs
	hasFinalWild := len(segs) > 0 && segs[len(segs)-1].kind == tokWildcard
	// Count consuming segs (skip predicates).
	var idxs []int
	for i := range segs {
		if segs[i].kind != tokPredicate {
			idxs = append(idxs, i)
		}
	}
	// Length check.
	if hasFinalWild {
		if len(touchSegs) < len(idxs) {
			return false
		}
	} else {
		if len(touchSegs) != len(idxs) {
			return false
		}
	}
	ri := 0
	for ii, si := range idxs {
		p := &segs[si]
		if hasFinalWild && ii == len(idxs)-1 {
			// Final wild — consume the rest.
			return ri < len(touchSegs)
		}
		req := touchSegs[ri]
		ri++
		switch p.kind {
		case tokLiteral:
			if p.lit != req {
				return false
			}
		case tokWildcard:
			// ok
		case tokInterp, tokMixed:
			// Both sides are wildcard-ish → accept.
		default:
			return false
		}
	}
	return true
}
