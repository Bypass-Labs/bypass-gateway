package tenant

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const validTenantYAML = `
id: acme
issuers: ["https://idp.example.com"]
audience: "aifw://acme"
role_allowlist: ["admin", "user"]
max_jwt_lifetime: 1h
max_clock_skew: 30s
allowed_algs: ["RS256"]
jwks_urls: ["https://idp.example.com/jwks"]
`

func TestLoadDir_Happy(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "b.yaml", validTenantYAML)
	writeFile(t, dir, "a.yml", strings.Replace(validTenantYAML, "acme", "widget", -1))
	writeFile(t, dir, "skip.txt", "ignored")

	got, err := LoadDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2, got %d", len(got))
	}
	// deterministic filename order: a.yml first
	if got[0].ID != "widget" || got[1].ID != "acme" {
		t.Errorf("order wrong: %s,%s", got[0].ID, got[1].ID)
	}
}

func TestLoadDir_UnknownField(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", validTenantYAML+"\nunknown_field: true\n")
	_, err := LoadDir(context.Background(), dir)
	if err == nil || !strings.Contains(err.Error(), "unknown_field") {
		t.Errorf("want unknown field error, got %v", err)
	}
}

func TestLoadDir_RejectsMultipleYAMLDocuments(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", validTenantYAML+"\n---\n"+validTenantYAML)
	_, err := LoadDir(context.Background(), dir)
	if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Errorf("want multiple-document error, got %v", err)
	}
}

func TestLoadDir_ByteCap(t *testing.T) {
	dir := t.TempDir()
	big := validTenantYAML + strings.Repeat("# pad\n", (512<<10)/6+2)
	writeFile(t, dir, "a.yaml", big)
	_, err := LoadDir(context.Background(), dir)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("want byte cap error, got %v", err)
	}
}

func TestLoadDir_MissingDir(t *testing.T) {
	_, err := LoadDir(context.Background(), filepath.Join(t.TempDir(), "nope"))
	if err == nil {
		t.Fatal("expected error")
	}
}
