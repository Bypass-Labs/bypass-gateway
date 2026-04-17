package setup

import (
	"sync"
	"testing"
)

func TestBuilder_AddTool(t *testing.T) {
	b := NewConfigBuilder("acme")
	tool := ToolDef{
		Name:          "search",
		Description:   "web search",
		SideEffect:    "none",
		Risk:          "low",
		TouchesScopes: []string{"public"},
	}
	if err := b.AddTool(tool); err != nil {
		t.Fatalf("AddTool: %v", err)
	}
	snap := b.GetConfig()
	if len(snap.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(snap.Tools))
	}
	if snap.Tools[0].Name != "search" {
		t.Errorf("expected tool name 'search', got %q", snap.Tools[0].Name)
	}
	if snap.Tenant != "acme" {
		t.Errorf("expected tenant 'acme', got %q", snap.Tenant)
	}
}

func TestBuilder_AddTool_Duplicate(t *testing.T) {
	b := NewConfigBuilder("acme")
	tool := ToolDef{Name: "search", Description: "web search"}
	if err := b.AddTool(tool); err != nil {
		t.Fatalf("first AddTool: %v", err)
	}
	if err := b.AddTool(tool); err == nil {
		t.Fatal("expected error on duplicate tool name, got nil")
	}
}

func TestBuilder_AddScope(t *testing.T) {
	b := NewConfigBuilder("acme")
	scope := ScopeDef{
		Pattern:        "pii:*",
		Classification: "sensitive",
		PII:            true,
	}
	if err := b.AddScope(scope); err != nil {
		t.Fatalf("AddScope: %v", err)
	}
	snap := b.GetConfig()
	if len(snap.Scopes) != 1 {
		t.Fatalf("expected 1 scope, got %d", len(snap.Scopes))
	}
	if snap.Scopes[0].Pattern != "pii:*" {
		t.Errorf("expected pattern 'pii:*', got %q", snap.Scopes[0].Pattern)
	}
	if !snap.Scopes[0].PII {
		t.Error("expected PII=true")
	}
}

func TestBuilder_AddScope_Duplicate(t *testing.T) {
	b := NewConfigBuilder("acme")
	scope := ScopeDef{Pattern: "pii:*", Classification: "sensitive"}
	if err := b.AddScope(scope); err != nil {
		t.Fatalf("first AddScope: %v", err)
	}
	if err := b.AddScope(scope); err == nil {
		t.Fatal("expected error on duplicate scope pattern, got nil")
	}
}

func TestBuilder_AddRole(t *testing.T) {
	b := NewConfigBuilder("acme")

	tool := ToolDef{Name: "search", Description: "web search"}
	if err := b.AddTool(tool); err != nil {
		t.Fatalf("AddTool: %v", err)
	}

	scope := ScopeDef{Pattern: "public:*", Classification: "public"}
	if err := b.AddScope(scope); err != nil {
		t.Fatalf("AddScope: %v", err)
	}

	role := RoleDef{
		Name:           "analyst",
		ToolsAllow:     []string{"search"},
		ScopesAllow:    []string{"public:*"},
		TokensPerDay:   10000,
		RequestsPerMin: 60,
		PIIPolicy:      "block",
	}
	if err := b.AddRole(role); err != nil {
		t.Fatalf("AddRole: %v", err)
	}

	snap := b.GetConfig()
	if len(snap.Roles) != 1 {
		t.Fatalf("expected 1 role, got %d", len(snap.Roles))
	}
	r := snap.Roles[0]
	if r.Name != "analyst" {
		t.Errorf("expected role name 'analyst', got %q", r.Name)
	}
	if r.TokensPerDay != 10000 {
		t.Errorf("expected TokensPerDay=10000, got %d", r.TokensPerDay)
	}
}

func TestBuilder_AddRole_Duplicate(t *testing.T) {
	b := NewConfigBuilder("acme")
	role := RoleDef{Name: "analyst"}
	if err := b.AddRole(role); err != nil {
		t.Fatalf("first AddRole: %v", err)
	}
	if err := b.AddRole(role); err == nil {
		t.Fatal("expected error on duplicate role name, got nil")
	}
}

func TestBuilder_SetIdentity(t *testing.T) {
	b := NewConfigBuilder("acme")
	ident := IdentityDef{
		Method:   "jwt",
		Issuers:  []string{"https://auth.example.com"},
		Audience: "acme-gateway",
		JWKSURLs: []string{"https://auth.example.com/.well-known/jwks.json"},
	}
	if err := b.SetIdentity(ident); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	snap := b.GetConfig()
	if snap.Identity.Method != "jwt" {
		t.Errorf("expected method 'jwt', got %q", snap.Identity.Method)
	}
	if snap.Identity.Audience != "acme-gateway" {
		t.Errorf("expected audience 'acme-gateway', got %q", snap.Identity.Audience)
	}
	if len(snap.Identity.Issuers) != 1 || snap.Identity.Issuers[0] != "https://auth.example.com" {
		t.Errorf("unexpected issuers: %v", snap.Identity.Issuers)
	}
}

func TestBuilder_AddAPIKey(t *testing.T) {
	b := NewConfigBuilder("acme")
	key := APIKeyDef{
		ID:    "key-001",
		Sub:   "service-account",
		Roles: []string{"analyst"},
	}
	if err := b.AddAPIKey(key); err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}
	snap := b.GetConfig()
	if len(snap.APIKeys) != 1 {
		t.Fatalf("expected 1 api key, got %d", len(snap.APIKeys))
	}
	if snap.APIKeys[0].ID != "key-001" {
		t.Errorf("expected ID 'key-001', got %q", snap.APIKeys[0].ID)
	}
}

func TestBuilder_AddAPIKey_Duplicate(t *testing.T) {
	b := NewConfigBuilder("acme")
	key := APIKeyDef{ID: "key-001", Sub: "service-account"}
	if err := b.AddAPIKey(key); err != nil {
		t.Fatalf("first AddAPIKey: %v", err)
	}
	if err := b.AddAPIKey(key); err == nil {
		t.Fatal("expected error on duplicate API key ID, got nil")
	}
}

func TestBuilder_GetConfig_DeepCopy(t *testing.T) {
	b := NewConfigBuilder("acme")
	if err := b.AddTool(ToolDef{Name: "search", TouchesScopes: []string{"public"}}); err != nil {
		t.Fatalf("AddTool: %v", err)
	}
	snap := b.GetConfig()
	// Mutate the snapshot — internal state must not change.
	snap.Tools[0].Name = "mutated"
	snap.Tools = append(snap.Tools, ToolDef{Name: "extra"})

	snap2 := b.GetConfig()
	if len(snap2.Tools) != 1 {
		t.Errorf("internal Tools slice was affected by external mutation: len=%d", len(snap2.Tools))
	}
	if snap2.Tools[0].Name != "search" {
		t.Errorf("internal Tools[0].Name was mutated: %q", snap2.Tools[0].Name)
	}
}

func TestBuilder_ThreadSafe(t *testing.T) {
	b := NewConfigBuilder("acme")
	names := []string{
		"tool-0", "tool-1", "tool-2", "tool-3", "tool-4",
		"tool-5", "tool-6", "tool-7", "tool-8", "tool-9",
	}
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	for i, name := range names {
		wg.Add(1)
		go func(idx int, n string) {
			defer wg.Done()
			errs[idx] = b.AddTool(ToolDef{Name: n, Description: "concurrent tool"})
		}(i, name)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d AddTool error: %v", i, err)
		}
	}

	snap := b.GetConfig()
	if len(snap.Tools) != len(names) {
		t.Errorf("expected %d tools, got %d", len(names), len(snap.Tools))
	}
}
