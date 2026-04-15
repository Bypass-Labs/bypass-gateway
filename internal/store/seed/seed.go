// Package seed imports tenant/role/catalog YAML into a store.Store.
// Seed runs exactly once per database; subsequent calls check the
// seed_state row and no-op when the source hash matches.
package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/tenant"
)

// FromDir is the canonical entry point. It loads every tenant YAML
// under tenantsDir, the role file at rolesPath, and the catalog file
// at catalogPath, and imports them into s. The seed_state table is
// updated on success. If the store was already seeded with a
// different source hash, ErrSeeded is returned.
func FromDir(ctx context.Context, s store.Store, tenantsDir, rolesPath, catalogPath string) error {
	srcHash, err := hashSources(tenantsDir, rolesPath, catalogPath)
	if err != nil {
		return fmt.Errorf("seed: hash sources: %w", err)
	}
	state, err := s.SeedState(ctx)
	if err != nil {
		return err
	}
	if state.Seeded && state.SourceHash == srcHash {
		return nil
	}
	if state.Seeded && state.SourceHash != srcHash {
		return store.ErrSeeded
	}

	tenants, err := tenant.LoadDir(ctx, tenantsDir)
	if err != nil {
		return fmt.Errorf("seed: load tenants: %w", err)
	}
	for _, t := range tenants {
		if err := s.UpsertTenant(ctx, t, nil); err != nil {
			return fmt.Errorf("seed: upsert tenant %s: %w", t.ID, err)
		}
		// Import the tenant's pre-hashed API keys from YAML. Without this
		// the seed silently drops every api_keys[] entry (the UpsertTenant
		// path handles tenants + issuers + salts only). Each call is
		// idempotent via ON CONFLICT DO NOTHING so re-seeding is safe.
		for _, k := range t.APIKeys {
			if err := s.ImportSeedAPIKey(ctx, t.ID, k); err != nil {
				return fmt.Errorf("seed: apikey %s/%s: %w", t.ID, k.ID, err)
			}
		}
	}

	if rolesPath != "" {
		raw, err := os.ReadFile(rolesPath)
		if err != nil {
			return fmt.Errorf("seed: read roles: %w", err)
		}
		id, err := s.CreateRoleVersion(ctx, store.CreateRoleVersionInput{
			Name:     "default",
			SpecYAML: raw,
		})
		if err != nil {
			return fmt.Errorf("seed: role version: %w", err)
		}
		if err := s.PromoteRoleVersion(ctx, id, nil); err != nil {
			return fmt.Errorf("seed: promote role: %w", err)
		}
	}

	if catalogPath != "" {
		raw, err := os.ReadFile(catalogPath)
		if err != nil {
			return fmt.Errorf("seed: read catalog: %w", err)
		}
		sum := sha256.Sum256(raw)
		if _, err := s.InsertCatalogVersion(ctx, store.InsertCatalogVersionInput{
			Raw:       raw,
			SHA256Hex: hex.EncodeToString(sum[:]),
		}); err != nil {
			return fmt.Errorf("seed: catalog: %w", err)
		}
	}

	if err := s.MarkSeeded(ctx, srcHash, nil); err != nil {
		return fmt.Errorf("seed: mark seeded: %w", err)
	}
	return s.WriteAdminAudit(ctx, store.AdminAuditEvent{
		Action:  "seed.apply",
		Target:  "store",
		Outcome: "ok",
	})
}

// hashSources computes a deterministic hash over all seed sources so
// re-running seed on unchanged bytes is a no-op.
func hashSources(tenantsDir, rolesPath, catalogPath string) (string, error) {
	h := sha256.New()
	entries, err := os.ReadDir(tenantsDir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(tenantsDir, n))
		if err != nil {
			return "", err
		}
		h.Write([]byte(n))
		h.Write(raw)
	}
	for _, p := range []string{rolesPath, catalogPath} {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		h.Write([]byte(filepath.Base(p)))
		h.Write(raw)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum), nil
}
