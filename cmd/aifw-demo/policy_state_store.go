package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aifw/aifw/internal/policy"
	"gopkg.in/yaml.v3"
)

var errRoleStatePersistence = errors.New("role state persistence failed")

type roleStateStore interface {
	SaveRoleState(ctx context.Context, tenantID string, roles []policy.Role) error
}

type orgRegistryRoleStateStore struct {
	registry *OrgRegistry
}

func hydrateRoleManagerFromOrgs(ctx context.Context, rm *roleManager, orgs []*OrgRecord) error {
	if rm == nil {
		return errors.New("role manager unavailable")
	}
	for _, rec := range orgs {
		if rec == nil || strings.TrimSpace(rec.TenantID) == "" {
			return errors.New("invalid organization role state")
		}
		roles := rec.PolicyRoles
		rm.mu.Lock()
		var err error
		if len(roles) == 0 {
			// Backfill orgs created by builds predating durable policy roles.
			err = rm.applyTenantRolesLocked(ctx, rec.TenantID, defaultTenantRoles())
		} else {
			err = rm.hydrateTenantRolesLocked(ctx, rec.TenantID, roles)
		}
		rm.mu.Unlock()
		if err != nil {
			return fmt.Errorf("hydrate role state for %q: %w", rec.TenantID, err)
		}
	}
	return nil
}

func (s *orgRegistryRoleStateStore) SaveRoleState(ctx context.Context, tenantID string, roles []policy.Role) error {
	if s == nil || s.registry == nil {
		return fmt.Errorf("%w: organization registry unavailable", errRoleStatePersistence)
	}
	if err := s.registry.UpdatePolicyRoles(ctx, tenantID, roles); err != nil {
		return fmt.Errorf("%w: %w", errRoleStatePersistence, err)
	}
	return nil
}

func encodePolicyRoles(tenantID string, roles []policy.Role) ([]byte, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("tenant id is required")
	}
	wire := struct {
		Tenant string        `yaml:"tenant"`
		Roles  []policy.Role `yaml:"roles"`
	}{Tenant: tenantID, Roles: roles}
	raw, err := yaml.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("encode policy roles: %w", err)
	}
	return raw, nil
}

func decodePolicyRoles(ctx context.Context, tenantID string, raw []byte) ([]policy.Role, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	rs, err := policy.LoadRoleSet(ctx, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decode policy roles for %q: %w", tenantID, err)
	}
	if rs.Tenant != tenantID {
		return nil, fmt.Errorf("decode policy roles: tenant mismatch: row=%q payload=%q", tenantID, rs.Tenant)
	}
	return rs.RolesSlice(), nil
}

func clonePolicyRoles(in []policy.Role) []policy.Role {
	out := make([]policy.Role, len(in))
	for i := range in {
		out[i] = in[i]
		out[i].Extends = append([]string(nil), in[i].Extends...)
		out[i].Perms.Models.Allow = append([]string(nil), in[i].Perms.Models.Allow...)
		out[i].Perms.Models.Deny = append([]string(nil), in[i].Perms.Models.Deny...)
		out[i].Perms.Tools.Allow = append([]string(nil), in[i].Perms.Tools.Allow...)
		out[i].Perms.Tools.Deny = append([]string(nil), in[i].Perms.Tools.Deny...)
		out[i].Perms.DataScopes.Allow = append([]string(nil), in[i].Perms.DataScopes.Allow...)
		out[i].Perms.DataScopes.Deny = append([]string(nil), in[i].Perms.DataScopes.Deny...)
		out[i].Perms.Topics.Deny = append([]string(nil), in[i].Perms.Topics.Deny...)
	}
	return out
}
