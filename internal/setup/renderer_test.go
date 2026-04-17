package setup

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
)

func TestRenderSummary(t *testing.T) {
	b := buildValidConfig()
	s := b.RenderSummary()
	if !strings.Contains(s, "test-tenant") {
		t.Fatal("summary missing tenant")
	}
	if !strings.Contains(s, "search") {
		t.Fatal("summary missing tool name")
	}
	if !strings.Contains(s, "analyst") {
		t.Fatal("summary missing role name")
	}
}

func TestRenderCatalogYAML_RoundTrip(t *testing.T) {
	b := buildValidConfig()
	yamlBytes, err := b.RenderCatalogYAML()
	if err != nil {
		t.Fatalf("RenderCatalogYAML: %v", err)
	}

	_, err = catalog.Load(context.Background(), bytes.NewReader(yamlBytes))
	if err != nil {
		t.Fatalf("catalog.Load round-trip failed: %v\nYAML:\n%s", err, string(yamlBytes))
	}
}

func TestRenderRolesYAML_ContainsRoleAndPermissions(t *testing.T) {
	b := buildValidConfig()
	yamlBytes, err := b.RenderRolesYAML()
	if err != nil {
		t.Fatalf("RenderRolesYAML: %v", err)
	}
	s := string(yamlBytes)
	if !strings.Contains(s, "analyst") {
		t.Fatal("roles YAML missing role name")
	}
	if !strings.Contains(s, "pii_policy") {
		t.Fatal("roles YAML missing pii_policy")
	}
	if !strings.Contains(s, "tokens_per_day") {
		t.Fatal("roles YAML missing tokens_per_day")
	}
	if !strings.Contains(s, "tools") {
		t.Fatal("roles YAML missing tools section")
	}
}

func TestRenderTenantYAML(t *testing.T) {
	b := buildValidConfig()
	yamlBytes, err := b.RenderTenantYAML()
	if err != nil {
		t.Fatalf("RenderTenantYAML: %v", err)
	}
	s := string(yamlBytes)
	if !strings.Contains(s, "test-tenant") {
		t.Fatal("tenant YAML missing tenant id")
	}
	if !strings.Contains(s, "aifw://test-tenant") {
		t.Fatal("tenant YAML missing audience")
	}
}
