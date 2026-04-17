package setup

import "testing"

func buildValidConfig() *ConfigBuilder {
	b := NewConfigBuilder("test-tenant")
	_ = b.AddTool(ToolDef{Name: "search", Description: "search docs", SideEffect: "read", Risk: "low"})
	_ = b.AddScope(ScopeDef{Pattern: "docs", Classification: "internal", PII: false})
	_ = b.AddTopic(TopicDef{ID: "compliance", Description: "compliance topics"})
	_ = b.AddRole(RoleDef{
		Name:           "analyst",
		ToolsAllow:     []string{"search"},
		ToolsDeny:      nil,
		ScopesAllow:    []string{"docs"},
		ScopesDeny:     nil,
		TopicsDeny:     []string{"compliance"},
		TokensPerDay:   10000,
		RequestsPerMin: 60,
		PIIPolicy:      "block",
	})
	_ = b.SetIdentity(IdentityDef{Method: "jwt"})
	return b
}

func TestValidate_ValidConfig(t *testing.T) {
	b := buildValidConfig()
	errs := b.Validate()
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
}

func TestValidate_MissingTools(t *testing.T) {
	b := buildValidConfig()
	b.Tools = nil
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "tools" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected validation error for field 'tools'")
	}
}

func TestValidate_MissingRoles(t *testing.T) {
	b := buildValidConfig()
	b.Roles = nil
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected validation error for field 'roles'")
	}
}

func TestValidate_MissingIdentity(t *testing.T) {
	b := buildValidConfig()
	b.Identity = IdentityDef{}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "identity" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected validation error for field 'identity'")
	}
}

func TestValidate_UnknownToolInRole(t *testing.T) {
	b := buildValidConfig()
	b.Roles[0].ToolsAllow = []string{"nonexistent"}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles[analyst].tools_allow" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error for unknown tool, got %v", errs)
	}
}

func TestValidate_UnknownToolDenyInRole(t *testing.T) {
	b := buildValidConfig()
	b.Roles[0].ToolsDeny = []string{"ghost"}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles[analyst].tools_deny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error for unknown tool deny, got %v", errs)
	}
}

func TestValidate_UnknownScopeInRole(t *testing.T) {
	b := buildValidConfig()
	b.Roles[0].ScopesAllow = []string{"unknown-scope"}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles[analyst].scopes_allow" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error for unknown scope, got %v", errs)
	}
}

func TestValidate_UnknownScopeDenyInRole(t *testing.T) {
	b := buildValidConfig()
	b.Roles[0].ScopesDeny = []string{"nope"}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles[analyst].scopes_deny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error for unknown scope deny, got %v", errs)
	}
}

func TestValidate_UnknownTopicInRole(t *testing.T) {
	b := buildValidConfig()
	b.Roles[0].TopicsDeny = []string{"unknown-topic"}
	errs := b.Validate()
	found := false
	for _, e := range errs {
		if e.Field == "roles[analyst].topics_deny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error for unknown topic, got %v", errs)
	}
}
