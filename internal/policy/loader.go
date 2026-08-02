package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aifw/aifw/internal/catalog"
)

// RoleSet is an immutable collection of parsed (but not yet compiled) roles.
// Compilation (scope patterns, ABAC predicates, derived deny) happens in
// policy.New when the RoleSet is bound to a catalog.
type RoleSet struct {
	Tenant  string
	Version string // sha256-short of canonical role YAML

	roles        []Role // raw; stable order for hashing/iter
	byName       map[string]*Role
	catalogHash  [32]byte // optional binding to a specific catalog (non-zero means bound)
	hashFull     [32]byte
	loadWarnings []LoadWarning
}

// LoadWarning is a non-fatal diagnostic emitted by LoadRoleSet.
type LoadWarning struct {
	Code    string
	Role    string
	Message string
}

// RolesSlice returns a copy of the internal roles slice.
func (rs *RoleSet) RolesSlice() []Role {
	out := make([]Role, len(rs.roles))
	copy(out, rs.roles)
	return out
}

// Warnings returns the non-fatal load-time diagnostics.
func (rs *RoleSet) Warnings() []LoadWarning {
	out := make([]LoadWarning, len(rs.loadWarnings))
	copy(out, rs.loadWarnings)
	return out
}

// rawRoleSet is the YAML wire form.
type rawRoleSet struct {
	Tenant string `yaml:"tenant"`
	Roles  []Role `yaml:"roles"`
}

// LoadRoleSet parses a role YAML document. Unknown fields are rejected.
// Cross-catalog validation is deferred to policy.New.
func LoadRoleSet(ctx context.Context, r io.Reader) (*RoleSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", ErrInvalidRole)
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var raw rawRoleSet
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: empty document", ErrInvalidRole)
		}
		if isUnknownFieldErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrUnknownField, err)
		}
		return nil, fmt.Errorf("%w: yaml decode: %v", ErrInvalidRole, err)
	}
	var trailing yaml.Node
	if err := dec.Decode(&trailing); err == nil {
		return nil, fmt.Errorf("%w: multiple YAML documents are not supported", ErrInvalidRole)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: yaml trailing document: %v", ErrInvalidRole, err)
	}
	if strings.TrimSpace(raw.Tenant) == "" {
		return nil, fmt.Errorf("%w: tenant empty", ErrInvalidRole)
	}
	if len(raw.Roles) == 0 {
		return nil, fmt.Errorf("%w: no roles", ErrInvalidRole)
	}

	byName := make(map[string]*Role, len(raw.Roles))
	for i := range raw.Roles {
		r := &raw.Roles[i]
		if r.Name == "" {
			return nil, fmt.Errorf("%w: roles[%d] empty name", ErrInvalidRole, i)
		}
		if _, dup := byName[r.Name]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRole, r.Name)
		}
		byName[r.Name] = r
		// F2: strict enum for mode/pii (tenant package accepts "" as valid;
		// here we additionally reject non-empty values that are not in the
		// closed enum — matches the plan's strict-enum footgun rule).
		switch r.Perms.Mode {
		case "", "block", "monitor", "shadow":
		default:
			return nil, fmt.Errorf("%w: role %q bad mode %q", ErrInvalidRole, r.Name, r.Perms.Mode)
		}
		switch r.Perms.PIIPolicy {
		case "", "block", "redact", "log":
		default:
			return nil, fmt.Errorf("%w: role %q bad pii_policy %q", ErrInvalidRole, r.Name, r.Perms.PIIPolicy)
		}
		if budget := r.Perms.Budgets.TokensPerDay; budget < 0 || budget > MaxTokensPerDay {
			return nil, fmt.Errorf("%w: role %q tokens_per_day must be between 0 and %d", ErrInvalidRole, r.Name, MaxTokensPerDay)
		}
		if budget := r.Perms.Budgets.RequestsPerMinute; budget < 0 || budget > MaxRequestsPerMinute {
			return nil, fmt.Errorf("%w: role %q requests_per_minute must be between 0 and %d", ErrInvalidRole, r.Name, MaxRequestsPerMinute)
		}
		// F3: no wildcards in tool grants.
		for _, t := range r.Perms.Tools.Allow {
			if t == "*" || strings.Contains(t, "*") {
				return nil, fmt.Errorf("%w: role %q tool allow %q", ErrToolGrantWildcard, r.Name, t)
			}
		}
		for _, t := range r.Perms.Tools.Deny {
			if t == "*" || strings.Contains(t, "*") {
				return nil, fmt.Errorf("%w: role %q tool deny %q", ErrToolGrantWildcard, r.Name, t)
			}
		}
	}

	rs := &RoleSet{
		Tenant: raw.Tenant,
		roles:  raw.Roles,
		byName: byName,
	}
	// F11: empty pii → default block; warn.
	for i := range rs.roles {
		if rs.roles[i].Perms.PIIPolicy == "" {
			rs.roles[i].Perms.PIIPolicy = "block"
			rs.loadWarnings = append(rs.loadWarnings, LoadWarning{
				Code: "empty_pii_policy", Role: rs.roles[i].Name,
				Message: "pii_policy empty; defaulting to block",
			})
		}
	}
	// F12: shadow mode on sensitive roles.
	for i := range rs.roles {
		if rs.roles[i].Sensitive && rs.roles[i].Perms.Mode == "shadow" {
			rs.loadWarnings = append(rs.loadWarnings, LoadWarning{
				Code: "shadow_on_sensitive", Role: rs.roles[i].Name,
				Message: "role is sensitive and mode is shadow",
			})
		}
	}

	// Hash canonical form.
	canon, err := yaml.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: canonical marshal: %v", ErrInvalidRole, err)
	}
	sum := sha256.Sum256(canon)
	rs.hashFull = sum
	rs.Version = hex.EncodeToString(sum[:])[:16]
	return rs, nil
}

// LoadRoleSetFile is a convenience wrapper.
func LoadRoleSetFile(ctx context.Context, path string) (*RoleSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrInvalidRole, path, err)
	}
	defer f.Close()
	return LoadRoleSet(ctx, f)
}

// BindCatalog stamps the catalog hash onto the RoleSet. policy.New refuses
// a bound RoleSet whose hash differs from the catalog it is compiled against.
func (rs *RoleSet) BindCatalog(c *catalog.Catalog) {
	rs.catalogHash = c.HashFull()
}

func isUnknownFieldErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not found in type")
}
