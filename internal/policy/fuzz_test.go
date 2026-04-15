package policy

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
)

func FuzzPolicyLoad(f *testing.F) {
	seeds := []string{
		`tenant: acme
roles:
  - role: r
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
`,
		``,
		`tenant: acme`,
		`not yaml`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	ctx := context.Background()
	cat, err := catalog.LoadFile(ctx, filepath.Join("testdata", "catalog_acme.yaml"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic: %v on %q", r, in)
			}
		}()
		rs, err := LoadRoleSet(ctx, strings.NewReader(in))
		if err != nil {
			return
		}
		_, _ = New(ctx, cat, rs)
	})
}
