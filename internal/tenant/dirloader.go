package tenant

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxTenantFileBytes caps per-file size; a tenant definition is small.
const maxTenantFileBytes = 512 << 10 // 512 KiB

// LoadDir reads every *.yaml / *.yml file in dir, strict-decodes each into
// a *Tenant, and returns them in filename order. Tenants are NOT validated
// here — call NewMemoryStore to validate the collection.
func LoadDir(ctx context.Context, dir string) ([]*Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("tenant: read dir %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var out []*Tenant
	for _, name := range names {
		p := filepath.Join(dir, name)
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("tenant: read %s: %w", p, err)
		}
		if len(raw) > maxTenantFileBytes {
			return nil, fmt.Errorf("tenant: %s exceeds %d bytes", p, maxTenantFileBytes)
		}
		var t Tenant
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&t); err != nil {
			return nil, fmt.Errorf("tenant: decode %s: %w", p, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			if err != nil {
				return nil, fmt.Errorf("tenant: decode trailing content in %s: %w", p, err)
			}
			return nil, fmt.Errorf("tenant: %s contains multiple YAML documents", p)
		}
		tt := t
		out = append(out, &tt)
	}
	return out, nil
}
