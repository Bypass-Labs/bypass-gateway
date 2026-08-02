package policy

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
)

// helper to build (cat, engine) from raw role yaml against the shared acme
// catalog. Returns the error of whichever step failed.
func loadRolesAgainstAcme(t *testing.T, yaml string) (*Engine, error) {
	t.Helper()
	ctx := context.Background()
	cat, err := catalog.LoadFile(ctx, filepath.Join("testdata", "catalog_acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := LoadRoleSet(ctx, strings.NewReader(yaml))
	if err != nil {
		return nil, err
	}
	return New(ctx, cat, rs)
}

func TestPolicyLoad_UnknownYAMLField_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    extends: []
    when: ""
    bogus: 1
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrUnknownField) {
		t.Fatalf("want ErrUnknownField, got %v", err)
	}
}

func TestPolicyLoad_MultipleYAMLDocuments_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
`
	_, err := LoadRoleSet(context.Background(), strings.NewReader(y+"\n---\n"+y))
	if !errors.Is(err, ErrInvalidRole) || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("want multiple-document ErrInvalidRole, got %v", err)
	}
}

func TestPolicyLoad_UnknownEnum_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      mode: explode
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("want ErrInvalidRole for bad mode, got %v", err)
	}
}

func TestPolicyLoad_InvalidBudgetsRejected(t *testing.T) {
	for _, tc := range []struct {
		name    string
		budgets string
	}{
		{name: "negative daily tokens", budgets: "tokens_per_day: -1"},
		{name: "oversized daily tokens", budgets: "tokens_per_day: 1000000001"},
		{name: "negative rpm", budgets: "requests_per_minute: -1"},
		{name: "oversized rpm", budgets: "requests_per_minute: 10000001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      budgets:
        ` + tc.budgets + `
`
			_, err := LoadRoleSet(context.Background(), strings.NewReader(y))
			if !errors.Is(err, ErrInvalidRole) {
				t.Fatalf("want ErrInvalidRole, got %v", err)
			}
		})
	}
}

func TestPolicyLoad_WildcardInToolGrant_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools:
        allow: ["*"]
      data_scopes: {}
      topics: {}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrToolGrantWildcard) {
		t.Fatalf("want ErrToolGrantWildcard, got %v", err)
	}
	y2 := `
tenant: acme
roles:
  - role: r
    permissions:
      tools:
        allow: ["kb.*"]
      data_scopes: {}
      topics: {}
`
	_, err = loadRolesAgainstAcme(t, y2)
	if !errors.Is(err, ErrToolGrantWildcard) {
		t.Fatalf("want ErrToolGrantWildcard for partial, got %v", err)
	}
}

func TestPolicyLoad_UndeclaredToolReference_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools:
        allow: [nonexistent.tool]
      data_scopes: {}
      topics: {}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrToolNotInCatalog) {
		t.Fatalf("want ErrToolNotInCatalog, got %v", err)
	}
}

func TestPolicyLoad_UndeclaredScopePattern_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes:
        allow: ["unknown:pattern"]
      topics: {}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrScopeNotInCatalog) {
		t.Fatalf("want ErrScopeNotInCatalog, got %v", err)
	}
}

func TestPolicyLoad_UndeclaredTopicReference_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes: {}
      topics:
        deny: [unknown_topic]
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("want ErrInvalidRole, got %v", err)
	}
}

func TestPolicyLoad_InheritanceCycle_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    extends: [b]
    permissions: {tools: {}, data_scopes: {}, topics: {}}
  - role: b
    extends: [a]
    permissions: {tools: {}, data_scopes: {}, topics: {}}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrInheritanceCycle) {
		t.Fatalf("want cycle, got %v", err)
	}
}

func TestPolicyLoad_InheritanceMissingRole_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    extends: [missing]
    permissions: {tools: {}, data_scopes: {}, topics: {}}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrInheritanceMissing) {
		t.Fatalf("want missing, got %v", err)
	}
}

func TestPolicyLoad_DuplicateRoleName_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    permissions: {tools: {}, data_scopes: {}, topics: {}}
  - role: a
    permissions: {tools: {}, data_scopes: {}, topics: {}}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrDuplicateRole) {
		t.Fatalf("want dup, got %v", err)
	}
}

func TestPolicyLoad_ABACUndeclaredAttribute_Rejected(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    when: 'identity.attributes.ghost == "x"'
    permissions: {tools: {}, data_scopes: {}, topics: {}}
`
	_, err := loadRolesAgainstAcme(t, y)
	if !errors.Is(err, ErrABACParse) {
		t.Fatalf("want ABAC parse err, got %v", err)
	}
}

func TestPolicyLoad_EmptyPIIPolicy_DefaultsToBlock(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := eng.ResolveRole("a")
	if !ok || r.effectivePII != "block" {
		t.Fatalf("expected block, got %v", r.effectivePII)
	}
	if len(eng.roleSet.Warnings()) == 0 {
		t.Fatal("expected a load warning for empty pii policy")
	}
}

func TestPolicyLoad_ShadowOnSensitive_Warns(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    sensitive: true
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      mode: shadow
      pii_policy: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range eng.roleSet.Warnings() {
		if w.Code == "shadow_on_sensitive" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected shadow_on_sensitive warning")
	}
}

func TestPolicyLoad_InheritanceTooDeep_Rejected(t *testing.T) {
	// 20 levels of extends. The visit iteration order depends on map
	// iteration; the test is robust because whichever role is visited first
	// must still traverse the full chain.
	var sb strings.Builder
	sb.WriteString("tenant: acme\nroles:\n")
	const N = 20
	for i := 0; i < N; i++ {
		next := "r0"
		if i > 0 {
			next = ""
		}
		_ = next
		sb.WriteString("  - role: r")
		sb.WriteString(itoa(i))
		sb.WriteString("\n    extends: [")
		if i+1 < N {
			sb.WriteString("r")
			sb.WriteString(itoa(i + 1))
		}
		sb.WriteString("]\n    permissions: {tools: {}, data_scopes: {}, topics: {}}\n")
	}
	_, err := loadRolesAgainstAcme(t, sb.String())
	if !errors.Is(err, ErrInheritanceTooDeep) {
		t.Fatalf("want too-deep, got %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [4]byte
	n := 0
	for i > 0 {
		buf[n] = byte('0' + i%10)
		i /= 10
		n++
	}
	// reverse
	out := make([]byte, n)
	for j := 0; j < n; j++ {
		out[j] = buf[n-1-j]
	}
	return string(out)
}
