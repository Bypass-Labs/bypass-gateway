package catalog

import (
	"fmt"
	"strings"
)

// validate runs lexical and string-equal cross-reference checks on a decoded
// Catalog. It does NOT build any indices; that happens in Load after this
// function returns nil.
//
// All errors wrap ErrInvalidCatalog and a more-specific sentinel.
func (c *Catalog) validate() error {
	if c.VersionInt < 1 {
		return fmt.Errorf("%w: catalog_version must be >=1", ErrInvalidCatalog)
	}
	if err := validateASCIINoSpace(c.Tenant, "tenant"); err != nil {
		return err
	}

	// Build a scope-pattern set for cross-ref. Duplicates are caught here.
	scopePatterns := make(map[string]struct{}, len(c.DataScopes))
	for i := range c.DataScopes {
		ds := &c.DataScopes[i]
		if ds.Pattern == "" {
			return fmt.Errorf("%w: data_scope[%d] empty pattern", ErrInvalidCatalog, i)
		}
		if _, dup := scopePatterns[ds.Pattern]; dup {
			return fmt.Errorf("%w: data_scope pattern %q", ErrDuplicateID, ds.Pattern)
		}
		scopePatterns[ds.Pattern] = struct{}{}
	}

	// Identity attributes first — patterns may reference them.
	attrKeys := make(map[string]struct{}, len(c.IdentityAttrs))
	for i, a := range c.IdentityAttrs {
		if a.Key == "" {
			return fmt.Errorf("%w: identity_attributes[%d] empty key", ErrInvalidCatalog, i)
		}
		// The ABAC when-clause parser can only reference keys matching
		// [A-Za-z_][A-Za-z0-9_]*. Reject anything else here with a clear error
		// rather than letting the operator define a key (e.g. "cost-center")
		// that the policy engine then refuses to parse with an opaque error.
		if !isValidAttrKey(a.Key) {
			return fmt.Errorf("%w: identity_attribute key %q must match [A-Za-z_][A-Za-z0-9_]* (referenceable in when-clauses)", ErrInvalidCatalog, a.Key)
		}
		if _, dup := attrKeys[a.Key]; dup {
			return fmt.Errorf("%w: identity_attribute %q", ErrDuplicateID, a.Key)
		}
		attrKeys[a.Key] = struct{}{}
		if a.Type == "" {
			return fmt.Errorf("%w: identity_attribute %q missing type", ErrInvalidCatalog, a.Key)
		}
		if a.Type == AttrEnum && len(a.Values) == 0 {
			return fmt.Errorf("%w: identity_attribute %q enum with empty values", ErrInvalidCatalog, a.Key)
		}
		if a.Type != AttrEnum && a.Ordered {
			return fmt.Errorf("%w: identity_attribute %q: ordered requires enum", ErrInvalidCatalog, a.Key)
		}
	}

	// Now fully validate each data scope (pattern lex + attr cross-ref + derived_from).
	for i := range c.DataScopes {
		ds := &c.DataScopes[i]
		if err := lexCheckPattern(ds.Pattern, attrKeys); err != nil {
			return fmt.Errorf("%w: data_scope[%d] pattern %q: %v", ErrInvalidScopePattern, i, ds.Pattern, err)
		}
		if ds.Classification == "" {
			return fmt.Errorf("%w: data_scope %q missing classification", ErrInvalidCatalog, ds.Pattern)
		}
		if ds.DerivedFrom != "" {
			if _, ok := scopePatterns[ds.DerivedFrom]; !ok {
				return fmt.Errorf("%w: data_scope %q derived_from %q not declared", ErrInvalidCatalog, ds.Pattern, ds.DerivedFrom)
			}
		}
	}

	// Models.
	modelIDs := make(map[string]struct{}, len(c.Models))
	for i, m := range c.Models {
		if m.ID == "" {
			return fmt.Errorf("%w: models[%d] empty id", ErrInvalidCatalog, i)
		}
		if _, dup := modelIDs[m.ID]; dup {
			return fmt.Errorf("%w: model %q", ErrDuplicateID, m.ID)
		}
		modelIDs[m.ID] = struct{}{}
		if m.Provider == "" {
			return fmt.Errorf("%w: model %q missing provider", ErrInvalidCatalog, m.ID)
		}
		if err := validateASCIINoSpace(m.ID, "model.id"); err != nil {
			return err
		}
	}

	// Tools.
	toolNames := make(map[string]struct{}, len(c.Tools))
	for i := range c.Tools {
		t := &c.Tools[i]
		if t.Name == "" {
			return fmt.Errorf("%w: tools[%d] empty name", ErrInvalidCatalog, i)
		}
		if _, dup := toolNames[t.Name]; dup {
			return fmt.Errorf("%w: tool %q", ErrDuplicateID, t.Name)
		}
		toolNames[t.Name] = struct{}{}
		if t.SideEffect == "" {
			return fmt.Errorf("%w: tool %q missing side_effect", ErrInvalidCatalog, t.Name)
		}
		if t.Risk == "" {
			return fmt.Errorf("%w: tool %q missing risk", ErrInvalidCatalog, t.Name)
		}
		if t.PIIExposure == "" {
			return fmt.Errorf("%w: tool %q missing pii_exposure", ErrInvalidCatalog, t.Name)
		}
		argNames := make(map[string]struct{}, len(t.Arguments))
		for _, a := range t.Arguments {
			if a.Name == "" {
				return fmt.Errorf("%w: tool %q has unnamed argument", ErrInvalidCatalog, t.Name)
			}
			if _, dup := argNames[a.Name]; dup {
				return fmt.Errorf("%w: tool %q argument %q", ErrDuplicateID, t.Name, a.Name)
			}
			argNames[a.Name] = struct{}{}
			if a.Type == ArgEnum && len(a.Values) == 0 {
				return fmt.Errorf("%w: tool %q enum arg %q missing values", ErrInvalidCatalog, t.Name, a.Name)
			}
			if a.Type != ArgEnum && len(a.Values) != 0 {
				return fmt.Errorf("%w: tool %q non-enum arg %q has values", ErrInvalidCatalog, t.Name, a.Name)
			}
			if a.Type == ArgEnum {
				seen := make(map[string]struct{}, len(a.Values))
				for _, v := range a.Values {
					if _, dup := seen[v]; dup {
						return fmt.Errorf("%w: tool %q enum arg %q value %q", ErrDuplicateID, t.Name, a.Name, v)
					}
					seen[v] = struct{}{}
				}
			}
		}
		// F15: touches_scopes must each string-equal a declared pattern.
		for _, p := range t.TouchesScopes {
			if _, ok := scopePatterns[p]; !ok {
				return fmt.Errorf("%w: tool %q touches %q", ErrCatalogToolTouchesUnknown, t.Name, p)
			}
		}
	}

	// Topics.
	topicIDs := make(map[string]struct{}, len(c.Topics))
	for i, tp := range c.Topics {
		if tp.ID == "" {
			return fmt.Errorf("%w: topics[%d] empty id", ErrInvalidCatalog, i)
		}
		if _, dup := topicIDs[tp.ID]; dup {
			return fmt.Errorf("%w: topic %q", ErrDuplicateID, tp.ID)
		}
		topicIDs[tp.ID] = struct{}{}
		for _, s := range tp.RelatedScopes {
			if _, ok := scopePatterns[s]; !ok {
				return fmt.Errorf("%w: topic %q related_scope %q", ErrTopicRelatedUnknown, tp.ID, s)
			}
		}
	}

	return nil
}

// isValidAttrKey reports whether key matches the ABAC identifier grammar
// [A-Za-z_][A-Za-z0-9_]* — the only keys a when-clause can reference.
func isValidAttrKey(key string) bool {
	for i := 0; i < len(key); i++ {
		c := key[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
			(i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return len(key) > 0
}

// validateASCIINoSpace rejects empty strings and any byte that is whitespace
// or control, or non-ASCII.
func validateASCIINoSpace(s, field string) error {
	if s == "" {
		return fmt.Errorf("%w: %s empty", ErrInvalidCatalog, field)
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7F || b > 0x7F || b == ' ' || b == '\t' {
			return fmt.Errorf("%w: %s contains invalid byte 0x%02x", ErrInvalidCatalog, field, b)
		}
	}
	return nil
}

// lexCheckPattern performs a byte-level lexical validation of a scope pattern
// without building a ScopePattern. It enforces:
//
//   - no control bytes, no 0x7F, no non-ASCII
//   - no '\' or '/' anywhere
//   - no ".." substring in any segment
//   - empty segments are rejected (including leading/trailing — the trailing
//     ':' case is illegal)
//   - '*' must occupy a whole segment (foo*bar is rejected)
//   - balanced ${...} interpolations, body one of sub|tenant|attributes.<ident>
//   - if attributes.X appears, X must be a declared identity attribute key
//   - maximum 16 segments
//
// This is intentionally not shared with policy/scopes.tokenize — catalog is a
// leaf. A test in policy/scopes_test.go (TestScopeLex_AgreesWithPolicyTokenize)
// pins the two implementations against a shared corpus.
func lexCheckPattern(raw string, attrKeys map[string]struct{}) error {
	if raw == "" {
		return fmt.Errorf("empty pattern")
	}
	// Bytes.
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7F || b > 0x7F {
			return fmt.Errorf("control or non-ASCII byte at %d", i)
		}
		if b == '\\' || b == '/' {
			return fmt.Errorf("disallowed byte %q at %d", b, i)
		}
	}
	// Split on ':'. Balanced ${...} is handled before splitting? No — ':' is
	// not legal inside an interp body (interp body is sub|tenant|attributes.X),
	// so naive split is safe.
	segs := strings.Split(raw, ":")
	if len(segs) > 16 {
		return fmt.Errorf("too many segments (%d > 16)", len(segs))
	}
	for i, seg := range segs {
		if seg == "" {
			return fmt.Errorf("empty segment at index %d", i)
		}
		if strings.Contains(seg, "..") {
			return fmt.Errorf("path-traversal '..' in segment %d", i)
		}
		if err := lexCheckSegment(seg, attrKeys); err != nil {
			return fmt.Errorf("segment %d: %v", i, err)
		}
	}
	return nil
}

func lexCheckSegment(seg string, attrKeys map[string]struct{}) error {
	// Whole-segment wildcard.
	if seg == "*" {
		return nil
	}
	if strings.Contains(seg, "*") {
		return fmt.Errorf("'*' must occupy a whole segment, got %q", seg)
	}
	// Scan for interpolation or predicate.
	// A segment may be:
	//   - literal
	//   - interp: ${body}
	//   - mixed literal + interp, e.g. "assigned_to:${sub}" — but the colon
	//     already split, so within a segment mixed is allowed, e.g.
	//     "prefix-${sub}-suffix".
	//   - predicate: key<op><rhs> where key is literal, op is one of
	//     ==,!=,<=,>=,<,> and rhs is literal or ${interp}
	// Rather than re-implement the full matcher here, we only enforce the
	// byte-level and interpolation constraints. The policy package's tokenize
	// enforces the full grammar.

	// Walk the segment, resolving interpolations.
	i := 0
	for i < len(seg) {
		if seg[i] == '$' {
			if i+1 >= len(seg) || seg[i+1] != '{' {
				return fmt.Errorf("stray '$' at %d", i)
			}
			end := strings.IndexByte(seg[i:], '}')
			if end < 0 {
				return fmt.Errorf("unclosed interpolation")
			}
			body := seg[i+2 : i+end]
			if err := lexCheckInterpBody(body, attrKeys); err != nil {
				return err
			}
			i += end + 1
			continue
		}
		if !isLitByte(seg[i]) {
			return fmt.Errorf("invalid byte %q at %d", seg[i], i)
		}
		i++
	}
	return nil
}

func lexCheckInterpBody(body string, attrKeys map[string]struct{}) error {
	if body == "" {
		return fmt.Errorf("empty interpolation")
	}
	if body == "sub" || body == "tenant" {
		return nil
	}
	const pfx = "attributes."
	if !strings.HasPrefix(body, pfx) {
		return fmt.Errorf("unknown interpolation %q", body)
	}
	key := body[len(pfx):]
	if key == "" {
		return fmt.Errorf("empty attribute key")
	}
	if !isIdent(key) {
		return fmt.Errorf("invalid attribute ident %q", key)
	}
	if _, ok := attrKeys[key]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownAttribute, key)
	}
	return nil
}

// isLitByte reports whether b is a valid literal-segment byte: ASCII
// alnum, '_', '-', '.', or predicate operators '=','!','<','>'. ':' is the
// segment separator and is never a literal byte here. '*' is handled
// separately (whole-segment only).
func isLitByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z':
		return true
	case b >= 'A' && b <= 'Z':
		return true
	case b >= '0' && b <= '9':
		return true
	case b == '_' || b == '-' || b == '.':
		return true
	case b == '=' || b == '!' || b == '<' || b == '>':
		return true
	}
	return false
}

func isIdent(s string) bool {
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
