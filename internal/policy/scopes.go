package policy

import (
	"fmt"
	"strings"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/identity"
)

// Maximum number of segments in a pattern or a tokenized resource.
const maxScopeSegments = 16

// tokenKind categorizes a parsed pattern segment.
type tokenKind uint8

const (
	tokLiteral tokenKind = iota
	tokWildcard
	tokInterp    // pure ${...} segment
	tokMixed     // literal + ${...} interleaved
	tokPredicate // lhs op rhs (rhs may be literal or interp)
)

// patSeg is a parsed pattern segment. For tokMixed and tokInterp, `parts`
// contains alternating literal / interp fragments.
type patSeg struct {
	kind    tokenKind
	lit     string
	parts   []segPart // tokMixed / tokInterp
	pKey    string    // tokPredicate left-hand attribute ref (bare ident; attribute key)
	pOp     string    // tokPredicate operator
	pRhsLit string    // tokPredicate rhs literal, if not interp
	pRhsInt *segPart  // tokPredicate rhs interp, if set
}

// segPart is either a literal byte run or an interpolation ref.
type segPart struct {
	isInterp bool
	lit      string // when !isInterp
	kind     interpKind
	attrKey  string // when kind==interpAttr
}

type interpKind uint8

const (
	interpNone interpKind = iota
	interpSub
	interpTenant
	interpAttr
)

// ScopePattern is a compiled scope pattern. Raw is kept for debug, logs,
// and round-trip comparisons; segs is the parsed form used by Match.
type ScopePattern struct {
	Raw  string
	segs []patSeg
}

// String returns the raw pattern text.
func (p *ScopePattern) String() string { return p.Raw }

// compileScopePattern parses and validates a pattern against the catalog's
// declared identity attributes.
func compileScopePattern(raw string, cat *catalog.Catalog) (*ScopePattern, error) {
	segsRaw, err := splitAndCheckPattern(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPattern, raw, err)
	}
	out := &ScopePattern{Raw: raw, segs: make([]patSeg, 0, len(segsRaw))}
	for i, seg := range segsRaw {
		finalPos := i == len(segsRaw)-1
		ps, err := parsePatSeg(seg, finalPos, cat)
		if err != nil {
			return nil, fmt.Errorf("%w: %s segment %d: %v", ErrInvalidPattern, raw, i, err)
		}
		out.segs = append(out.segs, ps)
	}
	return out, nil
}

// splitAndCheckPattern runs the byte-level tokenizer checks on a raw pattern
// and splits it into raw segment strings. It does NOT parse predicates or
// interpolations — that is parsePatSeg's job.
func splitAndCheckPattern(raw string) ([]string, error) {
	if raw == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	if err := byteCheck(raw); err != nil {
		return nil, err
	}
	segs := strings.Split(raw, ":")
	if len(segs) > maxScopeSegments {
		return nil, fmt.Errorf("too many segments (%d > %d)", len(segs), maxScopeSegments)
	}
	for i, seg := range segs {
		if seg == "" {
			return nil, fmt.Errorf("empty segment at index %d", i)
		}
		if strings.Contains(seg, "..") {
			return nil, fmt.Errorf("path-traversal '..' in segment %d", i)
		}
	}
	return segs, nil
}

// byteCheck enforces the tokenizer byte rules from plan §8.1.
func byteCheck(s string) error {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7F {
			return fmt.Errorf("control byte 0x%02x at %d", b, i)
		}
		if b > 0x7F {
			return fmt.Errorf("non-ASCII byte at %d", i)
		}
		if b == '\\' || b == '/' {
			return fmt.Errorf("disallowed byte %q at %d", b, i)
		}
	}
	return nil
}

// parsePatSeg parses a single pattern segment.
func parsePatSeg(seg string, finalPos bool, cat *catalog.Catalog) (patSeg, error) {
	_ = finalPos // used only by matcher length rules
	if seg == "*" {
		return patSeg{kind: tokWildcard}, nil
	}
	if strings.Contains(seg, "*") {
		return patSeg{}, fmt.Errorf("'*' must occupy a whole segment")
	}
	// Predicate detection: if the segment contains a comparison operator
	// outside any ${} block and the lhs is a bare ident, treat as predicate.
	if op, opAt := findTopLevelOp(seg); op != "" {
		return parsePredicate(seg, op, opAt, cat)
	}
	// Otherwise: literal or mixed/interp.
	parts, err := parseLiteralOrInterp(seg, cat)
	if err != nil {
		return patSeg{}, err
	}
	// If parts is a single literal, collapse to tokLiteral.
	if len(parts) == 1 && !parts[0].isInterp {
		return patSeg{kind: tokLiteral, lit: parts[0].lit}, nil
	}
	// If parts is a single interp, mark as tokInterp.
	if len(parts) == 1 && parts[0].isInterp {
		return patSeg{kind: tokInterp, parts: parts}, nil
	}
	return patSeg{kind: tokMixed, parts: parts}, nil
}

// findTopLevelOp looks for a comparison operator OUTSIDE ${} blocks, and
// returns the operator string and the byte position where it starts. Returns
// ("", -1) if no operator found.
func findTopLevelOp(seg string) (string, int) {
	depth := 0
	for i := 0; i < len(seg); i++ {
		if seg[i] == '$' && i+1 < len(seg) && seg[i+1] == '{' {
			depth++
			i++
			continue
		}
		if seg[i] == '}' && depth > 0 {
			depth--
			continue
		}
		if depth > 0 {
			continue
		}
		if i+1 < len(seg) {
			two := seg[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" {
				return two, i
			}
		}
		if seg[i] == '<' || seg[i] == '>' {
			return string(seg[i]), i
		}
	}
	return "", -1
}

func parsePredicate(seg, op string, opAt int, cat *catalog.Catalog) (patSeg, error) {
	lhs := seg[:opAt]
	rhs := seg[opAt+len(op):]
	if lhs == "" || rhs == "" {
		return patSeg{}, fmt.Errorf("predicate with empty side: %q", seg)
	}
	if !isBareIdent(lhs) {
		return patSeg{}, fmt.Errorf("predicate lhs must be a bare ident: %q", lhs)
	}
	// lhs must be a declared catalog identity attribute.
	attr, ok := cat.AttrByKey(lhs)
	if !ok {
		return patSeg{}, fmt.Errorf("%w: %q", ErrABACUnknownAttribute, lhs)
	}
	// Ordered operators require the attribute to be ordered.
	if op != "==" && op != "!=" {
		if !attr.Ordered {
			return patSeg{}, fmt.Errorf("%w: %q", ErrABACUnorderedComparison, lhs)
		}
	}
	ps := patSeg{kind: tokPredicate, pKey: lhs, pOp: op}
	// RHS: literal or ${interp}.
	if strings.HasPrefix(rhs, "${") {
		if !strings.HasSuffix(rhs, "}") || len(rhs) < 3 {
			return patSeg{}, fmt.Errorf("predicate rhs interp malformed: %q", rhs)
		}
		body := rhs[2 : len(rhs)-1]
		sp, err := makeInterpPart(body, cat)
		if err != nil {
			return patSeg{}, err
		}
		ps.pRhsInt = &sp
	} else {
		if err := checkLiteralBytes(rhs); err != nil {
			return patSeg{}, err
		}
		ps.pRhsLit = rhs
	}
	return ps, nil
}

// parseLiteralOrInterp breaks a segment (no operators) into alternating
// literal / interp parts.
func parseLiteralOrInterp(seg string, cat *catalog.Catalog) ([]segPart, error) {
	var out []segPart
	i := 0
	for i < len(seg) {
		if seg[i] == '$' {
			if i+1 >= len(seg) || seg[i+1] != '{' {
				return nil, fmt.Errorf("stray '$' at %d", i)
			}
			// find closing '}'
			closeAt := -1
			for j := i + 2; j < len(seg); j++ {
				if seg[j] == '}' {
					closeAt = j
					break
				}
			}
			if closeAt < 0 {
				return nil, fmt.Errorf("unclosed interpolation")
			}
			body := seg[i+2 : closeAt]
			sp, err := makeInterpPart(body, cat)
			if err != nil {
				return nil, err
			}
			out = append(out, sp)
			i = closeAt + 1
			continue
		}
		// Literal run up to next '$' or end.
		j := i
		for j < len(seg) && seg[j] != '$' {
			if !isLiteralByte(seg[j]) {
				return nil, fmt.Errorf("invalid literal byte %q at %d", seg[j], j)
			}
			j++
		}
		out = append(out, segPart{lit: seg[i:j]})
		i = j
	}
	return out, nil
}

func makeInterpPart(body string, cat *catalog.Catalog) (segPart, error) {
	if body == "" {
		return segPart{}, fmt.Errorf("empty interpolation body")
	}
	switch body {
	case "sub":
		return segPart{isInterp: true, kind: interpSub}, nil
	case "tenant":
		return segPart{isInterp: true, kind: interpTenant}, nil
	}
	const pfx = "attributes."
	if !strings.HasPrefix(body, pfx) {
		return segPart{}, fmt.Errorf("unknown interpolation %q", body)
	}
	key := body[len(pfx):]
	if !isBareIdent(key) {
		return segPart{}, fmt.Errorf("invalid attribute ident %q", key)
	}
	if _, ok := cat.AttrByKey(key); !ok {
		return segPart{}, fmt.Errorf("%w: %q", ErrABACUnknownAttribute, key)
	}
	return segPart{isInterp: true, kind: interpAttr, attrKey: key}, nil
}

func isBareIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b >= 'a' && b <= 'z':
		case b >= 'A' && b <= 'Z':
		case i > 0 && (b >= '0' && b <= '9'):
		case b == '_':
		default:
			return false
		}
	}
	return true
}

func isLiteralByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z':
		return true
	case b >= 'A' && b <= 'Z':
		return true
	case b >= '0' && b <= '9':
		return true
	case b == '_' || b == '-' || b == '.':
		return true
	}
	return false
}

func checkLiteralBytes(s string) error {
	for i := 0; i < len(s); i++ {
		if !isLiteralByte(s[i]) {
			return fmt.Errorf("invalid byte %q at %d", s[i], i)
		}
	}
	return nil
}

// ---------------- matching ----------------

// tokenizeResource splits a caller-provided resource string into segments
// and runs the same byte-level safety checks as the pattern tokenizer. The
// returned slice is the list of segments; interpolation is NOT performed —
// callers pre-interpolate before passing resources in.
func tokenizeResource(raw string) ([]string, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty", ErrInvalidResource)
	}
	if err := byteCheck(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResource, err)
	}
	// Resources may not contain '$' either (bare interpolation is NOT a
	// resource). '$' and '{' '}' all fail byteCheck? No — byteCheck allows
	// '$' '{' '}' as they are printable ASCII. Reject explicitly.
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == '$' || b == '{' || b == '}' {
			return nil, fmt.Errorf("%w: interpolation byte %q at %d", ErrInvalidResource, b, i)
		}
		// Resources are pure literals (no predicate operators either).
		if b == '=' || b == '!' || b == '<' || b == '>' || b == '*' {
			return nil, fmt.Errorf("%w: meta byte %q at %d", ErrInvalidResource, b, i)
		}
	}
	segs := strings.Split(raw, ":")
	if len(segs) > maxScopeSegments {
		return nil, fmt.Errorf("%w: too many segments", ErrInvalidResource)
	}
	for i, s := range segs {
		if s == "" {
			return nil, fmt.Errorf("%w: empty segment %d", ErrInvalidResource, i)
		}
		if strings.Contains(s, "..") {
			return nil, fmt.Errorf("%w: '..' in segment %d", ErrInvalidResource, i)
		}
		for j := 0; j < len(s); j++ {
			if !isLiteralByte(s[j]) {
				return nil, fmt.Errorf("%w: invalid byte %q at seg %d", ErrInvalidResource, s[j], i)
			}
		}
	}
	return segs, nil
}

// resolveInterp returns the interpolated literal for a given segPart.
// Empty resolution (empty string, or re-validation failure) returns
// ("", false). The caller must treat false as "match fails".
func resolveInterp(p segPart, id *identity.Identity) (string, bool) {
	if !p.isInterp {
		return p.lit, true
	}
	var v string
	switch p.kind {
	case interpSub:
		v = id.Sub
	case interpTenant:
		v = id.Tenant
	case interpAttr:
		v = id.Attributes[p.attrKey]
	default:
		return "", false
	}
	if v == "" {
		return "", false
	}
	// Re-validate: the resolved value must not contain bytes that would
	// let an attacker escape to a new segment or smuggle path-traversal.
	if !isValidInterpValue(v) {
		return "", false
	}
	return v, true
}

func isValidInterpValue(v string) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if b < 0x20 || b == 0x7F || b > 0x7F {
			return false
		}
		if b == ':' || b == '\\' || b == '/' || b == '*' {
			return false
		}
		if b == '$' || b == '{' || b == '}' {
			return false
		}
	}
	if strings.Contains(v, "..") {
		return false
	}
	return true
}

// matchSeg checks whether a request segment matches a parsed pattern segment
// given the caller identity. It does NOT handle wildcard (the caller manages
// wildcard control-flow in Match).
func matchSeg(p *patSeg, reqSeg string, id *identity.Identity, cat *catalog.Catalog) bool {
	switch p.kind {
	case tokLiteral:
		return p.lit == reqSeg
	case tokInterp, tokMixed:
		// Build interpolated literal, segment-by-segment.
		var sb strings.Builder
		sb.Grow(len(reqSeg))
		for i := range p.parts {
			v, ok := resolveInterp(p.parts[i], id)
			if !ok {
				return false
			}
			sb.WriteString(v)
		}
		return sb.String() == reqSeg
	case tokPredicate:
		// The request segment must be of the form key:value? No — the request
		// format is just the value (the key is implied by position). The
		// whole resource is a key:value:... chain, but predicate segments are
		// attribute-driven filters over the IDENTITY, not over the request.
		// They are used in patterns like "tickets:clearance<=${attributes.clearance}:*".
		// In that construction the "tickets" segment is literal, the next
		// segment is the predicate, the trailing wildcard consumes request
		// segments. Matching a predicate segment thus does NOT consume a
		// request segment — it is a boolean side-condition.
		return evalPredicate(p, id, cat)
	case tokWildcard:
		return true
	}
	return false
}

// evalPredicate evaluates a predicate segment against the identity.
func evalPredicate(p *patSeg, id *identity.Identity, cat *catalog.Catalog) bool {
	lhs := id.Attributes[p.pKey]
	if lhs == "" {
		return false
	}
	var rhs string
	if p.pRhsInt != nil {
		v, ok := resolveInterp(*p.pRhsInt, id)
		if !ok {
			return false
		}
		rhs = v
	} else {
		rhs = p.pRhsLit
	}
	switch p.pOp {
	case "==":
		return lhs == rhs
	case "!=":
		return lhs != rhs
	}
	// Ordered operators — look up ordinal positions.
	attr, ok := cat.AttrByKey(p.pKey)
	if !ok || !attr.Ordered {
		return false
	}
	li := indexOfString(attr.Values, lhs)
	ri := indexOfString(attr.Values, rhs)
	if li < 0 || ri < 0 {
		return false
	}
	switch p.pOp {
	case "<":
		return li < ri
	case "<=":
		return li <= ri
	case ">":
		return li > ri
	case ">=":
		return li >= ri
	}
	return false
}

func indexOfString(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

// Match reports whether the given tokenized request matches this pattern
// under the caller identity.
func (p *ScopePattern) Match(reqSegs []string, id *identity.Identity, cat *catalog.Catalog) bool {
	return matchPattern(p, reqSegs, id, cat)
}

// matchPattern walks the pattern and request segments in lockstep.
// Wildcard semantics: a non-final tokWildcard matches exactly one request
// segment; a final-position tokWildcard matches one-or-more.
// Predicate segments are side-conditions and do NOT consume request segments.
func matchPattern(p *ScopePattern, req []string, id *identity.Identity, cat *catalog.Catalog) bool {
	// Count the number of CONSUMING segments in the pattern (predicates
	// don't consume). This is needed to validate request length.
	consuming := 0
	hasFinalWild := false
	for i := range p.segs {
		if p.segs[i].kind != tokPredicate {
			consuming++
		}
		if i == len(p.segs)-1 && p.segs[i].kind == tokWildcard {
			hasFinalWild = true
		}
	}
	if hasFinalWild {
		// Must cover the non-wildcard consuming prefix AND have at least
		// one extra segment for the trailing *.
		if len(req) < consuming {
			return false
		}
	} else {
		if len(req) != consuming {
			return false
		}
	}

	ri := 0
	for i := range p.segs {
		seg := &p.segs[i]
		if seg.kind == tokPredicate {
			if !evalPredicate(seg, id, cat) {
				return false
			}
			continue
		}
		// Final wildcard: consume the tail.
		if hasFinalWild && i == len(p.segs)-1 {
			// At least one remaining request segment required.
			if ri >= len(req) {
				return false
			}
			return true
		}
		// Non-final: must have a request segment here.
		if ri >= len(req) {
			return false
		}
		if !matchSeg(seg, req[ri], id, cat) {
			return false
		}
		ri++
	}
	return ri == len(req)
}
