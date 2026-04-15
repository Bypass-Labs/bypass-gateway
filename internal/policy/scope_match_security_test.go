package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/identity"
)

// These tests pin the scope pattern tokenizer and matcher's security
// properties. They use the shared acme catalog to get a plausible set of
// identity attributes available for ${...} interpolation.

func mustCompile(t *testing.T, cat *catalog.Catalog, raw string) *ScopePattern {
	t.Helper()
	p, err := compileScopePattern(raw, cat)
	if err != nil {
		t.Fatalf("compile %q: %v", raw, err)
	}
	return p
}

func tokOrFail(t *testing.T, s string) []string {
	t.Helper()
	segs, err := tokenizeResource(s)
	if err != nil {
		t.Fatalf("tokenize %q: %v", s, err)
	}
	return segs
}

func TestScopeMatch_NoBacktrackingComplexity(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "a:*:*:*:*:*:*:b")
	res := tokOrFail(t, "a:x:y:z:w:v:u:b")
	id := newIdentity("x", "acme", nil)
	start := time.Now()
	for i := 0; i < 10000; i++ {
		_ = p.Match(res, id, cat)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("matcher too slow — possible backtracking")
	}
}

func TestScopeMatch_RejectsPathTraversal(t *testing.T) {
	if _, err := tokenizeResource("tickets:assigned_to:alice/../../users:admin"); err == nil {
		t.Fatal("expected error")
	} else if !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("want ErrInvalidResource, got %v", err)
	}
}

func TestScopeMatch_RejectsUnicodeConfusable(t *testing.T) {
	_, err := tokenizeResource("tickets:assigned_to:\u0430lice") // cyrillic 'a'
	if !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("want ErrInvalidResource, got %v", err)
	}
}

func TestScopeMatch_RejectsControlChars(t *testing.T) {
	for _, b := range []byte{0x00, 0x0A, 0x1F, 0x7F} {
		if _, err := tokenizeResource("tickets:" + string([]byte{b})); err == nil {
			t.Fatalf("control 0x%02x should fail", b)
		}
	}
}

func TestScopeMatch_RejectsBackslashAndSlash(t *testing.T) {
	if _, err := tokenizeResource("tickets:foo\\bar"); err == nil {
		t.Fatal("backslash should fail")
	}
	if _, err := tokenizeResource("tickets:foo/bar"); err == nil {
		t.Fatal("slash should fail")
	}
}

func TestScopeMatch_RejectsEmptySegmentMidPattern(t *testing.T) {
	cat, _, _ := loadAcme(t)
	if _, err := compileScopePattern("foo::bar", cat); err == nil {
		t.Fatal("empty middle segment should fail")
	}
}

func TestScopeMatch_EmptyInterpolationNotWildcard(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "tickets:assigned_to:${sub}")
	id := newIdentity("", "acme", nil)
	res := tokOrFail(t, "tickets:assigned_to:alice")
	if p.Match(res, id, cat) {
		t.Fatal("empty sub should not wildcard-match")
	}
}

func TestScopeMatch_SubContainsColon_Fails(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "tickets:assigned_to:${sub}")
	id := newIdentity("alice:admin", "acme", nil)
	res := tokOrFail(t, "tickets:assigned_to:alice")
	if p.Match(res, id, cat) {
		t.Fatal("sub containing ':' should fail re-validation")
	}
}

func TestScopeMatch_LiteralCaseSensitive(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "kb:public")
	id := newIdentity("x", "acme", nil)
	res := tokOrFail(t, "kb:Public")
	if p.Match(res, id, cat) {
		t.Fatal("literal match must be case-sensitive")
	}
}

func TestScopeMatch_TrailingWildcardMultiSegment(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "tickets:*")
	id := newIdentity("x", "acme", nil)
	for _, r := range []string{"tickets:7", "tickets:assigned_to:alice", "tickets:a:b:c"} {
		if !p.Match(tokOrFail(t, r), id, cat) {
			t.Fatalf("expected match %q", r)
		}
	}
}

func TestScopeMatch_IntermediateWildcardSingleSegment(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "foo:*:bar")
	id := newIdentity("x", "acme", nil)
	if !p.Match(tokOrFail(t, "foo:x:bar"), id, cat) {
		t.Fatal("foo:x:bar should match foo:*:bar")
	}
	if p.Match(tokOrFail(t, "foo:x:y:bar"), id, cat) {
		t.Fatal("foo:x:y:bar should NOT match foo:*:bar")
	}
}

func TestScopeMatch_WildcardOnlyWholeSegment(t *testing.T) {
	cat, _, _ := loadAcme(t)
	if _, err := compileScopePattern("tickets:foo*bar", cat); err == nil {
		t.Fatal("foo*bar should be rejected")
	}
}

func TestScopeMatch_TrailingWildcardRejectsTraversal(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "tickets:*")
	id := newIdentity("x", "acme", nil)
	if _, err := tokenizeResource("tickets:assigned_to:alice/../../users:admin"); err == nil {
		t.Fatal("tokenizer should reject traversal")
	}
	// Sanity: a valid trailing request still works.
	if !p.Match(tokOrFail(t, "tickets:assigned_to:alice"), id, cat) {
		t.Fatal("baseline match failed")
	}
}

func TestScopeMatch_TrailingWildcardRejectsShorterRequest(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p := mustCompile(t, cat, "tickets:assigned_to:*")
	id := newIdentity("x", "acme", nil)
	if p.Match(tokOrFail(t, "tickets"), id, cat) {
		t.Fatal("request shorter than non-wildcard prefix must not match")
	}
}

func TestScopeMatch_DerivedFromCoversChild(t *testing.T) {
	cat, _, _ := loadAcme(t)
	// The acme catalog declares tickets:assigned_to:${sub} with
	// derived_from: tickets:*. Validate the catalog accepted it and the
	// policy matcher would accept it too.
	if _, ok := cat.ScopeByPattern("tickets:assigned_to:${sub}"); !ok {
		t.Fatal("child scope not declared")
	}
	parent := mustCompile(t, cat, "tickets:*")
	id := newIdentity("alice", "acme", nil)
	if !parent.Match(tokOrFail(t, "tickets:assigned_to:alice"), id, cat) {
		t.Fatal("parent must cover child resource")
	}
}

func TestScopeMatch_InterpolationOnPatternNotResource(t *testing.T) {
	// Resource strings containing $ / { / } must tokenize-fail.
	if _, err := tokenizeResource("tickets:${sub}"); err == nil {
		t.Fatal("resource with $ should fail")
	}
}

func TestTokenize_RejectsNonASCII_IsDeliberate(t *testing.T) {
	// Deliberate design choice — NFKC normalization is lossy. See plan §8.1.
	if _, err := tokenizeResource("tickets:caf\xC3\xA9"); err == nil {
		t.Fatal("non-ASCII should be rejected")
	}
}

// Helper: ensures the identity package is imported (also silences
// unused-import checks when tests vary).
var _ = identity.Identity{}
