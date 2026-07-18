package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
)

// adminGroup is a directory/organization group shown on the Users & groups
// screen. SSO-synced groups originate from the identity provider (read-only);
// manual groups are created by an admin for orgs that do not use SSO.
type adminGroup struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Source  string `json:"source"` // entra | okta | google | generic | manual
	Policy  string `json:"policy"`
	Members int    `json:"members"`
	Sync    string `json:"sync"` // synced | manual
}

func newGroupID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "grp-" + hex.EncodeToString(b[:])
}

// orgGroupsFor returns the groups for a tenant, seeding SSO-provisioned groups
// from the org registry on first access. Subsequent manual edits are kept in the
// in-memory store (demo scope).
func (rt *demoRuntime) orgGroupsFor(ctx context.Context, tenantID string) []adminGroup {
	rt.orgGroupsMu.Lock()
	defer rt.orgGroupsMu.Unlock()
	if v, ok := rt.orgGroups.Load(tenantID); ok {
		if g, ok2 := v.([]adminGroup); ok2 {
			return append([]adminGroup(nil), g...)
		}
	}
	seeded := []adminGroup{}
	if rt.orgRegistry != nil {
		if rec, err := rt.orgRegistry.LookupByTenant(ctx, tenantID); err == nil && rec != nil {
			src := rec.SSOProvider
			if src == "" || src == "none" {
				src = "manual"
			}
			for _, g := range rec.Groups {
				seeded = append(seeded, adminGroup{ID: g.ID, Name: g.Name, Source: src, Members: g.Count, Sync: "synced"})
			}
		}
	}
	rt.orgGroups.Store(tenantID, seeded)
	return append([]adminGroup(nil), seeded...)
}

func (rt *demoRuntime) mutateOrgGroups(ctx context.Context, tenantID string, fn func([]adminGroup) []adminGroup) []adminGroup {
	// Seed first (takes its own lock), then mutate under the lock.
	_ = rt.orgGroupsFor(ctx, tenantID)
	rt.orgGroupsMu.Lock()
	defer rt.orgGroupsMu.Unlock()
	cur, _ := rt.orgGroups.Load(tenantID)
	list, _ := cur.([]adminGroup)
	next := fn(append([]adminGroup(nil), list...))
	rt.orgGroups.Store(tenantID, next)
	return next
}

// handleAdminGroups exposes CRUD for org directory groups. SSO-synced groups are
// read-only; manual groups (source=manual) can be created, renamed, re-bound to a
// policy, and deleted. Tenant scope is enforced by withControlPlaneAuth.
func (s *demoServer) handleAdminGroups(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		tenantID = "meridian"
	}
	if s.rt == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	ssoManaged := false
	if s.rt.orgRegistry != nil {
		if rec, err := s.rt.orgRegistry.LookupByTenant(ctx, tenantID); err == nil && rec != nil && rec.SSOProvider != "" && rec.SSOProvider != "none" {
			ssoManaged = true
		}
	}
	respond := func() {
		writeJSON(w, http.StatusOK, map[string]any{"groups": s.rt.orgGroupsFor(ctx, tenantID), "sso_managed": ssoManaged})
	}
	switch r.Method {
	case http.MethodGet:
		respond()
	case http.MethodPost:
		var req struct {
			Name   string `json:"name"`
			Policy string `json:"policy"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 80 {
			http.Error(w, "group name is required (max 80 chars)", http.StatusBadRequest)
			return
		}
		s.rt.mutateOrgGroups(ctx, tenantID, func(list []adminGroup) []adminGroup {
			return append(list, adminGroup{ID: newGroupID(), Name: name, Source: "manual", Policy: strings.TrimSpace(req.Policy), Members: 0, Sync: "manual"})
		})
		respond()
	case http.MethodPut:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		var req struct {
			Name   string `json:"name"`
			Policy string `json:"policy"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if id == "" || name == "" || len(name) > 80 {
			http.Error(w, "id and group name are required", http.StatusBadRequest)
			return
		}
		found := false
		s.rt.mutateOrgGroups(ctx, tenantID, func(list []adminGroup) []adminGroup {
			for i := range list {
				if list[i].ID == id && list[i].Source == "manual" {
					list[i].Name = name
					list[i].Policy = strings.TrimSpace(req.Policy)
					found = true
				}
			}
			return list
		})
		if !found {
			http.Error(w, "manual group not found", http.StatusNotFound)
			return
		}
		respond()
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		found := false
		s.rt.mutateOrgGroups(ctx, tenantID, func(list []adminGroup) []adminGroup {
			out := list[:0]
			for _, g := range list {
				if g.ID == id && g.Source == "manual" {
					found = true
					continue
				}
				out = append(out, g)
			}
			return out
		})
		if !found {
			http.Error(w, "manual group not found", http.StatusNotFound)
			return
		}
		respond()
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
