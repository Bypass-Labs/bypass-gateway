package policy

import (
	"context"
	"testing"
)

// These tests target coverage gaps in the matcher and tool-authorize paths
// that the natural scenarios miss.

// parsePredicate + evalPredicate — require a role whose allow pattern uses
// a predicate segment like clearance>="internal":*. Because the acme
// catalog doesn't declare such a pattern, we declare a fresh one inline and
// exercise the compiler directly.
func TestScopePredicate_CompileAndEval(t *testing.T) {
	cat, _, _ := loadAcme(t)
	// clearance is declared ordered in the acme catalog.
	p, err := compileScopePattern(`finance:clearance>=internal:*`, cat)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	id := newIdentity("alice", "acme", map[string]string{"clearance": "confidential"})
	segs := tokOrFail(t, "finance:q1:revenue")
	if !p.Match(segs, id, cat) {
		t.Fatal("confidential >= internal should match")
	}
	// Lower clearance fails the predicate side-condition.
	id2 := newIdentity("alice", "acme", map[string]string{"clearance": "public"})
	if p.Match(segs, id2, cat) {
		t.Fatal("public >= internal should be false")
	}
}

func TestScopePredicate_EqOperator(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p, err := compileScopePattern(`finance:region==us:*`, cat)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	id := newIdentity("alice", "acme", map[string]string{"region": "us"})
	if !p.Match(tokOrFail(t, "finance:q1:x"), id, cat) {
		t.Fatal("region==us should match")
	}
	id2 := newIdentity("alice", "acme", map[string]string{"region": "eu"})
	if p.Match(tokOrFail(t, "finance:q1:x"), id2, cat) {
		t.Fatal("region!=us should not match")
	}
}

// tool_authorize interpolateCatalogPattern path — exercise via a tool whose
// touches_scopes resolves cleanly against identity. We add a synthetic
// catalog tool? Simpler: reuse user.list whose touches_scopes is
// "users:${tenant}:*" — that's a wildcard. We need a non-wildcard
// interpolated pattern. Easiest: use the response-path Resources instead,
// which is what production callers do, and which goes through
// authorizeScopeAccess directly.
func TestAuthorize_ResourcePath_AllowAndDeny(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool:      "ticket.read",
		Resources: []string{"tickets:42"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictAllow {
		t.Fatalf("want allow, got %+v", d)
	}
	// Now a resource the role does not allow.
	d2, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool:      "ticket.read",
		Resources: []string{"payroll:42"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d2.Verdict != VerdictBlock {
		t.Fatal("payroll should be denied")
	}
}

// Deny wins on resource path.
func TestAuthorize_ResourcePath_DenyWins(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {allow: [ticket.read]}
      data_scopes:
        allow: ["tickets:*"]
        deny: ["tickets:assigned_to:${sub}"]
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"r"}, Tool: "ticket.read",
		Resources: []string{"tickets:assigned_to:alice"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonScopeDeniedExplicit) {
		t.Fatalf("want scope_denied_explicit, got %+v", d.ReasonCodes)
	}
}

// Exercise interpolateCatalogPattern and its empty-sub denial path by
// directly invoking it. (Internal helper; test lives in package.)
func TestInterpolateCatalogPattern(t *testing.T) {
	got, ok := interpolateCatalogPattern("tickets:assigned_to:${sub}", "alice", "acme", nil)
	if !ok || got != "tickets:assigned_to:alice" {
		t.Fatalf("got %q ok=%v", got, ok)
	}
	if _, ok := interpolateCatalogPattern("a:${sub}", "", "acme", nil); ok {
		t.Fatal("empty sub should fail")
	}
	if _, ok := interpolateCatalogPattern("a:${sub}", "al:ice", "acme", nil); ok {
		t.Fatal("colon in sub should fail")
	}
	if _, ok := interpolateCatalogPattern("a:${tenant}", "x", "acme", nil); !ok {
		t.Fatal("tenant interp should work")
	}
	if _, ok := interpolateCatalogPattern("a:${attributes.region}", "x", "acme", map[string]string{"region": "eu"}); !ok {
		t.Fatal("attr interp should work")
	}
	if _, ok := interpolateCatalogPattern("a:${unknown}", "x", "acme", nil); ok {
		t.Fatal("unknown body should fail")
	}
	// wildcard should fail because the helper is for non-wildcard patterns
	// — but we do not call it with wildcard in production.
	if _, ok := interpolateCatalogPattern("", "x", "acme", nil); ok {
		t.Fatal("empty raw should fail")
	}
}

func TestEvaluate_NilInputs(t *testing.T) {
	_, _, eng := loadAcme(t)
	if _, err := eng.Evaluate(context.Background(), nil, nil); err == nil {
		t.Fatal("nil inputs should error")
	}
	id := newIdentity("alice", "acme", nil)
	if _, err := eng.Evaluate(context.Background(), id, nil); err == nil {
		t.Fatal("nil request should error")
	}
}

func TestEvaluate_CtxCanceled(t *testing.T) {
	_, _, eng := loadAcme(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	id := newIdentity("alice", "acme", nil)
	if _, err := eng.Evaluate(ctx, id, &Request{Identity: id}); err == nil {
		t.Fatal("canceled ctx should error")
	}
}

func TestNew_NilInputs(t *testing.T) {
	if _, err := New(context.Background(), nil, nil); err == nil {
		t.Fatal("nil inputs should error")
	}
}

func TestWhen_IdentitySubAndTenant(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    when: 'identity.sub == "alice" && identity.tenant == "acme"'
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
      models: {allow: [gpt-4o-mini]}
      pii_policy: block
      mode: block
  - role: s
    when: 'identity.sub != "bob" || identity.attributes.clearance >= "internal"'
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
      models: {allow: [gpt-4o-mini]}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	// alice@acme passes r.
	id := newIdentity("alice", "acme", nil)
	d, _ := eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"r"}, Model: "gpt-4o-mini"})
	if d.Verdict != VerdictAllow {
		t.Fatalf("alice/acme should pass: %+v", d)
	}
	// wrong sub fails r.
	id2 := newIdentity("mal", "acme", nil)
	d2, _ := eng.Evaluate(context.Background(), id2, &Request{Identity: id2, RoleNames: []string{"r"}})
	if d2.Verdict != VerdictBlock {
		t.Fatal("mal should fail sub check")
	}
	// Or-branch — bob with confidential passes s via OR.
	id3 := newIdentity("bob", "acme", map[string]string{"clearance": "confidential"})
	d3, _ := eng.Evaluate(context.Background(), id3, &Request{Identity: id3, RoleNames: []string{"s"}, Model: "gpt-4o-mini"})
	if d3.Verdict != VerdictAllow {
		t.Fatalf("bob with conf should pass: %+v", d3)
	}
}

func TestABAC_NotAndParens(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    when: '!(identity.attributes.region == "eu")'
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
      models: {allow: [gpt-4o-mini]}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", map[string]string{"region": "us"})
	d, _ := eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"r"}, Model: "gpt-4o-mini"})
	if d.Verdict != VerdictAllow {
		t.Fatalf("us region should pass !(eu): %+v", d)
	}
	id2 := newIdentity("alice", "acme", map[string]string{"region": "eu"})
	d2, _ := eng.Evaluate(context.Background(), id2, &Request{Identity: id2, RoleNames: []string{"r"}})
	if d2.Verdict != VerdictBlock {
		t.Fatal("eu region should fail !(eu)")
	}
}

func TestScopePattern_StringMethod(t *testing.T) {
	cat, _, _ := loadAcme(t)
	p, _ := compileScopePattern("tickets:*", cat)
	if p.String() != "tickets:*" {
		t.Fatalf("String(): %s", p.String())
	}
}

func TestCatalog_HashFull(t *testing.T) {
	cat, _, _ := loadAcme(t)
	full := cat.HashFull()
	if full == [32]byte{} {
		t.Fatal("zero hash")
	}
}

func TestNew_CatalogMismatch(t *testing.T) {
	cat, rs, _ := loadAcme(t)
	rs.BindCatalog(cat)
	// Load a different catalog with a different hash.
	y := `
catalog_version: 2
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: other
identity_attributes: []
models: []
data_scopes: []
tools: []
topics: []
`
	other, err := loadCatalogFromString(t, y)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), other, rs); err == nil {
		t.Fatal("expected catalog mismatch")
	}
}
