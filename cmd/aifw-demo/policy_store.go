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
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	dtos := make([]adminRoleDTO, len(rm.roles))
	for i := range rm.roles {
		dtos[i] = roleToDTO(&rm.roles[i])
	}
	writeJSON(w, 200, map[string]any{"policies": dtos})
}

// handleClientPolicies returns roles for client-side enforcement.
// GET /api/client/policies?app_id=...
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
	if _, ok := s.rt.orgRegistry.GetByAppID(appID); !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}

	rm := s.rt.roleMgr
	if rm == nil {
		writeJSON(w, 200, map[string]any{"policies": []any{}})
		return
	}
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	dtos := make([]adminRoleDTO, len(rm.roles))
	for i := range rm.roles {
		dtos[i] = roleToDTO(&rm.roles[i])
	}
	writeJSON(w, 200, map[string]any{"policies": dtos})
}
