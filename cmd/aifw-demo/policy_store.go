// policy_store.go — enforcement policy endpoints powered by the existing
// role-based policy engine. "Policies" = roles with enforcement mode.
//
// Admin manages enforcement through the same role language (mode, models_allow,
// pii_policy, topics_deny, etc.) used throughout the AI gateway. The client
// syncs these roles and evaluates requests locally.
package main

import (
	"errors"
	"net/http"
	"strings"
)

// handleAdminPolicies returns roles as enforcement policies.
// GET /api/admin/policies — list all roles with enforcement context.
func (s *demoServer) handleAdminPolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}
	rm := s.rt.roleMgr
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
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
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.fleetStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}
	appID := r.URL.Query().Get("app_id")
	if !validAppID.MatchString(appID) {
		writeJSON(w, 400, map[string]string{"error": "valid app_id query param required"})
		return
	}
	rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), appID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}
	deviceID := r.URL.Query().Get("device_id")
	if !validDeviceID.MatchString(deviceID) {
		writeJSON(w, 400, map[string]string{"error": "valid device_id query param required"})
		return
	}
	// Require a bearer token scoped to both this tenant and this device.
	if err := s.authClientDevice(r, rec, deviceID); err != nil {
		if errors.Is(err, errClientAuthUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy authentication unavailable"})
			return
		}
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}

	// Check if this device has an assigned role.
	assignedRole, roleErr := s.rt.fleetStore.GetDeviceRoleContext(r.Context(), rec.TenantID, deviceID)
	if roleErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}

	rm := s.rt.roleMgr
	if rm == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	var dtos []adminRoleDTO
	tenantRoles := rm.getRolesForTenant(rec.TenantID)
	if len(tenantRoles) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant has no policy roles configured"})
		return
	}
	if assignedRole != "" {
		// Return only the assigned role from the tenant's role list.
		for i := range tenantRoles {
			if tenantRoles[i].Name == assignedRole {
				dtos = append(dtos, roleToDTO(&tenantRoles[i]))
				break
			}
		}
		if dtos == nil {
			// An assigned role disappearing must not turn a device into an
			// effectively unprotected client with an empty policy set.
			writeJSON(w, http.StatusConflict, map[string]string{"error": "assigned policy role is unavailable"})
			return
		}
	} else {
		// No specific role assigned — return all of the tenant's roles.
		dtos = make([]adminRoleDTO, len(tenantRoles))
		for i := range tenantRoles {
			dtos[i] = roleToDTO(&tenantRoles[i])
		}
	}
	stripClientRoleWireFields(dtos) // client wire contract: no dashboard-only fields
	writeJSON(w, 200, map[string]any{"policies": dtos, "assigned_role": assignedRole})
}
