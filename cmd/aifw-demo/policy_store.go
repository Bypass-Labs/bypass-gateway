// policy_store.go — enforcement policy endpoints powered by the existing
// role-based policy engine. "Policies" = roles with enforcement mode.
//
// Admin manages enforcement through the same role language (mode, models_allow,
// pii_policy, topics_deny, etc.) used throughout the AI gateway. The client
// syncs these roles and evaluates requests locally.
package main

import (
	"net/http"
)

// handleAdminPolicies returns roles as enforcement policies.
// GET /api/admin/policies — list all roles with enforcement context.
func (s *demoServer) handleAdminPolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	rm := s.rt.roleMgr
	if rm == nil {
		writeJSON(w, 200, map[string]any{"policies": []any{}})
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	roles := rm.getRolesForTenant(tenantID)
	dtos := make([]adminRoleDTO, len(roles))
	for i := range roles {
		dtos[i] = roleToDTO(&roles[i])
	}
	writeJSON(w, 200, map[string]any{"policies": dtos})
}

// handleClientPolicies returns roles for client-side enforcement.
// GET /api/client/policies?app_id=...&device_id=...
// If device_id is provided and the device has an assigned role, only that
// role is returned. For provisioned tenants with no assigned role, return a
// default permissive policy (monitor-only). Demo tenant ("meridian") returns
// all roles for backward compat.
func (s *demoServer) handleClientPolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	appID := r.URL.Query().Get("app_id")
	if appID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id query param required"})
		return
	}
	rec, ok := s.rt.orgRegistry.GetByAppID(appID)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}

	// Check if this device has an assigned role.
	var assignedRole string
	if deviceID := r.URL.Query().Get("device_id"); deviceID != "" {
		assignedRole = s.rt.fleetStore.GetDeviceRole(deviceID)
	}

	rm := s.rt.roleMgr
	if rm == nil {
		writeJSON(w, 200, map[string]any{"policies": []any{}})
		return
	}
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	var dtos []adminRoleDTO
	if assignedRole != "" {
		// Return only the assigned role.
		for i := range rm.roles {
			if rm.roles[i].Name == assignedRole {
				dtos = append(dtos, roleToDTO(&rm.roles[i]))
				break
			}
		}
		if dtos == nil {
			dtos = []adminRoleDTO{}
		}
	} else if rec.TenantID == "meridian" {
		// Demo tenant — return all roles (backward compat).
		dtos = make([]adminRoleDTO, len(rm.roles))
		for i := range rm.roles {
			dtos[i] = roleToDTO(&rm.roles[i])
		}
	} else {
		// Provisioned tenant, no role assigned — return default monitor policy.
		// This prevents demo roles (ceo, cfo, etc.) from leaking to real tenants
		// and accidentally blocking models.
		dtos = []adminRoleDTO{{
			Name:        "default",
			Mode:        "monitor",
			ModelsAllow: []string{},
			ToolsAllow:  []string{},
			ToolsDeny:   []string{},
			ScopesAllow: []string{},
			ScopesDeny:  []string{},
			TopicsDeny:  []string{},
		}}
	}
	writeJSON(w, 200, map[string]any{"policies": dtos, "assigned_role": assignedRole})
}
