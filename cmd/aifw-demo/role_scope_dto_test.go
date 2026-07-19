package main

import (
	"testing"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/policy"
)

// The dashboard needs to read and write a policy's inheritance (extends) and
// attribute scope (when); these must round-trip through the admin DTOs.
func TestRoleDTORoundTripsExtendsAndWhen(t *testing.T) {
	role := policy.Role{
		Name:    "regional_finance",
		Extends: []string{"finance"},
		When:    `identity.attributes.region == "west"`,
	}
	dto := roleToDTO(&role)
	if len(dto.Extends) != 1 || dto.Extends[0] != "finance" {
		t.Fatalf("extends not exposed: %+v", dto.Extends)
	}
	if dto.When != `identity.attributes.region == "west"` {
		t.Fatalf("when not exposed: %q", dto.When)
	}
	back := dtoToRole(dto)
	if len(back.Extends) != 1 || back.Extends[0] != "finance" || back.When != role.When {
		t.Fatalf("round-trip lost scope: extends=%v when=%q", back.Extends, back.When)
	}
}

func TestRolePatchAppliesExtendsAndWhen(t *testing.T) {
	current := policy.Role{Name: "sales"}
	extends := []string{"all_employees"}
	when := `identity.attributes.department == "sales"`
	patch := adminRolePatchDTO{Extends: &extends, When: &when}
	if patch.empty() {
		t.Fatal("patch with extends/when must not be considered empty")
	}
	out := patch.apply(current)
	if len(out.Extends) != 1 || out.Extends[0] != "all_employees" {
		t.Fatalf("extends not applied: %v", out.Extends)
	}
	if out.When != when {
		t.Fatalf("when not applied: %q", out.When)
	}
	// A patch that omits them leaves the existing values untouched.
	untouched := (adminRolePatchDTO{}).apply(out)
	if untouched.When != when || len(untouched.Extends) != 1 {
		t.Fatalf("omitted patch cleared scope: extends=%v when=%q", untouched.Extends, untouched.When)
	}
}

// The scope builder needs the catalog's identity attributes (key + allowed
// values) to offer valid predicates.
func TestCatalogDTOExposesIdentityAttributes(t *testing.T) {
	cat := &catalog.Catalog{
		IdentityAttrs: []catalog.IdentityAttribute{
			{Key: "department", Type: "string"},
			{Key: "clearance", Type: "enum", Values: []string{"public", "internal", "restricted"}, Ordered: true},
		},
	}
	dto := buildCatalogDTO(cat)
	if len(dto.Attributes) != 2 {
		t.Fatalf("want 2 identity attributes, got %d", len(dto.Attributes))
	}
	if dto.Attributes[0].Key != "department" {
		t.Fatalf("first attribute key = %q", dto.Attributes[0].Key)
	}
	if !dto.Attributes[1].Ordered || len(dto.Attributes[1].Values) != 3 {
		t.Fatalf("clearance attribute not exposed with values/ordered: %+v", dto.Attributes[1])
	}
}
