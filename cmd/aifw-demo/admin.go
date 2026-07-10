// admin.go — role management admin API for the Meridian Regional Bank demo.
//
// Endpoints:
//
//	GET  /api/admin/roles           — list all roles with permissions
//	GET  /api/admin/roles/{name}    — get a single role
//	POST /api/admin/roles           — create a new role
//	PUT  /api/admin/roles/{name}    — update an existing role
//	DELETE /api/admin/roles/{name}  — delete a role
//	POST /api/admin/reload          — force policy reload from current roles
//	POST /api/admin/reset           — reset roles to seed defaults
//	GET  /api/admin/catalog         — returns available tools/scopes/topics for the editor
//	POST /api/admin/ai-suggest      — AI-assisted role suggestion
//
// Meridian changes take effect on the next demo policy request: the Go engine
// and OPA evaluator are both compiled before one atomic publication.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

// roleManager holds the mutable role state and the OPA evaluator.
// It wraps the immutable policy.Engine with a reload capability.
type roleManager struct {
	mu          sync.RWMutex
	roles       []policy.Role            // demo tenant ("meridian") roles
	tenantRoles map[string][]policy.Role // per-tenant roles for provisioned orgs
	pe          *policy.Engine
	opa         *policy.OPAEvaluator
	cat         *catalog.Catalog
	seedYAML    []byte // original roles.yaml for reset
	stateStore  roleStateStore
}

// defaultTenantRoles returns a sensible set of high-level department roles
// for newly provisioned tenants.
func defaultTenantRoles() []policy.Role {
	return []policy.Role{
		{Name: "engineering", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{}},
			Budgets:    policy.Budgets{TokensPerDay: 100000, RequestsPerMinute: 60},
			PIIPolicy:  "redact", Mode: "monitor",
		}},
		{Name: "customer_support", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{"mnpi", "legal_strategy"}},
			Budgets:    policy.Budgets{TokensPerDay: 50000, RequestsPerMinute: 30},
			PIIPolicy:  "redact", Mode: "monitor",
		}},
		{Name: "it", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{}},
			Budgets:    policy.Budgets{TokensPerDay: 80000, RequestsPerMinute: 60},
			PIIPolicy:  "log", Mode: "monitor",
		}},
		{Name: "executive", Sensitive: true, Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{}},
			Budgets:    policy.Budgets{TokensPerDay: 200000, RequestsPerMinute: 120},
			PIIPolicy:  "log", Mode: "monitor",
		}},
		{Name: "sales", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{"mnpi"}},
			Budgets:    policy.Budgets{TokensPerDay: 50000, RequestsPerMinute: 30},
			PIIPolicy:  "redact", Mode: "monitor",
		}},
		{Name: "hr", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{"mnpi", "competitor_pricing"}},
			Budgets:    policy.Budgets{TokensPerDay: 30000, RequestsPerMinute: 20},
			PIIPolicy:  "block", Mode: "monitor",
		}},
		{Name: "finance", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{}},
			Budgets:    policy.Budgets{TokensPerDay: 60000, RequestsPerMinute: 30},
			PIIPolicy:  "redact", Mode: "monitor",
		}},
		{Name: "legal", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{}},
			Budgets:    policy.Budgets{TokensPerDay: 40000, RequestsPerMinute: 20},
			PIIPolicy:  "block", Mode: "monitor",
		}},
		{Name: "marketing", Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: []string{}},
			Tools:      policy.ListRule{Allow: []string{}, Deny: []string{}},
			DataScopes: policy.ScopeRule{Allow: []string{}, Deny: []string{}},
			Topics:     policy.TopicRule{Deny: []string{"mnpi"}},
			Budgets:    policy.Budgets{TokensPerDay: 50000, RequestsPerMinute: 30},
			PIIPolicy:  "redact", Mode: "monitor",
		}},
	}
}

// tenantRolesForEnforcementMode creates default roles with the mode chosen
// during onboarding.
func tenantRolesForEnforcementMode(enforcementMode string) []policy.Role {
	// Map onboarding enforcement mode to role mode.
	var roleMode tenant.Mode
	switch enforcementMode {
	case "blocklist":
		roleMode = "block"
	case "allowlist":
		roleMode = "block"
	default:
		roleMode = "monitor"
	}
	roles := defaultTenantRoles()
	for i := range roles {
		roles[i].Perms.Mode = roleMode
	}
	return roles
}

// getRolesForTenant returns the role list for the given tenant.
// Demo tenant uses the shared demo roles; provisioned tenants get per-tenant roles.
// Must be called while holding at least rm.mu.RLock (for reads) or rm.mu.Lock (for writes).
// This method is read-only: it does NOT write to rm.tenantRoles; callers that need to
// initialise a new tenant's roles must do so under Lock via setRolesForTenant.
func (rm *roleManager) getRolesForTenant(tenantID string) []policy.Role {
	if tenantID == "" || tenantID == "meridian" {
		return rm.roles
	}
	roles, ok := rm.tenantRoles[tenantID]
	if !ok {
		// Return defaults without caching; callers that hold a write lock may
		// persist via setRolesForTenant if they need to.
		return defaultTenantRoles()
	}
	return roles
}

// setRolesForTenant stores the role list for a provisioned tenant.
func (rm *roleManager) setRolesForTenant(tenantID string, roles []policy.Role) {
	if rm.tenantRoles == nil {
		rm.tenantRoles = make(map[string][]policy.Role)
	}
	rm.tenantRoles[tenantID] = roles
}

// findTenantRole finds a role by name within a tenant's role list.
func (rm *roleManager) findTenantRole(tenantID, name string) *policy.Role {
	roles := rm.getRolesForTenant(tenantID)
	for i := range roles {
		if roles[i].Name == name {
			return &roles[i]
		}
	}
	return nil
}

type adminRoleDTO struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"`
	Mode        string   `json:"mode"`
}

func roleToDTO(r *policy.Role) adminRoleDTO {
	return adminRoleDTO{
		Name:        r.Name,
		Sensitive:   r.Sensitive,
		ToolsAllow:  nonNilS(r.Perms.Tools.Allow),
		ToolsDeny:   nonNilS(r.Perms.Tools.Deny),
		ScopesAllow: nonNilS(r.Perms.DataScopes.Allow),
		ScopesDeny:  nonNilS(r.Perms.DataScopes.Deny),
		TopicsDeny:  nonNilS(r.Perms.Topics.Deny),
		ModelsAllow: nonNilS(r.Perms.Models.Allow),
		TokensDay:   r.Perms.Budgets.TokensPerDay,
		RPM:         r.Perms.Budgets.RequestsPerMinute,
		PIIPolicy:   string(r.Perms.PIIPolicy),
		Mode:        string(r.Perms.Mode),
	}
}

func nonNilS(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type catalogDTO struct {
	Tools  []catalogToolDTO  `json:"tools"`
	Scopes []catalogScopeDTO `json:"scopes"`
	Topics []catalogTopicDTO `json:"topics"`
	Models []string          `json:"models"`
}

type catalogToolDTO struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type catalogScopeDTO struct {
	Pattern string `json:"pattern"`
}

type catalogTopicDTO struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

func buildCatalogDTO(cat *catalog.Catalog) catalogDTO {
	dto := catalogDTO{}
	for _, t := range cat.Tools {
		dto.Tools = append(dto.Tools, catalogToolDTO{Name: t.Name, Description: t.Description})
	}
	for _, s := range cat.DataScopes {
		dto.Scopes = append(dto.Scopes, catalogScopeDTO{Pattern: s.Pattern})
	}
	for _, t := range cat.Topics {
		dto.Topics = append(dto.Topics, catalogTopicDTO{ID: t.ID, Description: t.Description})
	}
	for _, m := range cat.Models {
		dto.Models = append(dto.Models, m.ID)
	}
	return dto
}

type compiledRoleState struct {
	roles []policy.Role
	pe    *policy.Engine
	opa   *policy.OPAEvaluator
}

// compileRoleState validates one role set through both policy implementations.
// Nothing in the live manager is changed unless every compilation succeeds.
func compileRoleState(ctx context.Context, tenantID string, roles []policy.Role, cat *catalog.Catalog) (*compiledRoleState, error) {
	if cat == nil {
		return nil, fmt.Errorf("admin: catalog is not initialized")
	}
	if strings.TrimSpace(tenantID) == "" {
		tenantID = "meridian"
	}
	raw, err := encodePolicyRoles(tenantID, roles)
	if err != nil {
		return nil, fmt.Errorf("admin: encode roles: %w", err)
	}
	rs, err := policy.LoadRoleSet(ctx, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("admin: validate roles: %w", err)
	}
	pe, err := policy.New(ctx, cat, rs)
	if err != nil {
		return nil, fmt.Errorf("admin: compile policy: %w", err)
	}
	data, err := policy.GenerateOPADataFromRoleSet(rs, cat)
	if err != nil {
		return nil, fmt.Errorf("admin: generate opa data: %w", err)
	}
	opa, err := policy.CompileOPA(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("admin: compile opa: %w", err)
	}
	return &compiledRoleState{roles: rs.RolesSlice(), pe: pe, opa: opa}, nil
}

// applyDemoRolesLocked compiles and atomically publishes a new Meridian role
// snapshot. The caller must hold rm.mu.Lock.
func (rm *roleManager) applyDemoRolesLocked(ctx context.Context, roles []policy.Role) error {
	state, err := compileRoleState(ctx, "meridian", roles, rm.cat)
	if err != nil {
		return err
	}
	rm.roles = state.roles
	rm.pe = state.pe
	rm.opa = state.opa
	return nil
}

// applyTenantRolesLocked compiles and durably stores a provisioned tenant's
// candidate before publishing it to client policy sync. The caller holds
// rm.mu.Lock, so a failed store write leaves the prior live roles untouched.
func (rm *roleManager) applyTenantRolesLocked(ctx context.Context, tenantID string, roles []policy.Role) error {
	state, err := compileRoleState(ctx, tenantID, roles, rm.cat)
	if err != nil {
		return err
	}
	if rm.stateStore != nil {
		if err := rm.stateStore.SaveRoleState(ctx, tenantID, state.roles); err != nil {
			return err
		}
	}
	rm.setRolesForTenant(tenantID, state.roles)
	return nil
}

// hydrateTenantRolesLocked validates durable state without writing it again.
// The caller holds rm.mu.Lock during startup hydration.
func (rm *roleManager) hydrateTenantRolesLocked(ctx context.Context, tenantID string, roles []policy.Role) error {
	state, err := compileRoleState(ctx, tenantID, roles, rm.cat)
	if err != nil {
		return err
	}
	rm.setRolesForTenant(tenantID, state.roles)
	return nil
}

// prepareTenantRolesLocked validates onboarding roles before the org record is
// created. Production uses both compilers; cat may be nil only in narrow org
// provisioning tests, where the strict role loader still validates the wire.
func (rm *roleManager) prepareTenantRolesLocked(ctx context.Context, tenantID string, roles []policy.Role) ([]policy.Role, error) {
	if rm.cat != nil {
		state, err := compileRoleState(ctx, tenantID, roles, rm.cat)
		if err != nil {
			return nil, err
		}
		return state.roles, nil
	}
	raw, err := encodePolicyRoles(tenantID, roles)
	if err != nil {
		return nil, err
	}
	return decodePolicyRoles(ctx, tenantID, raw)
}

func writeRoleMutationError(w http.ResponseWriter, err error) {
	if errors.Is(err, errRoleStatePersistence) {
		http.Error(w, "failed to persist policy state", http.StatusInternalServerError)
		return
	}
	http.Error(w, err.Error(), http.StatusBadRequest)
}

// policyEngine returns an immutable engine snapshot. A request can retain the
// returned pointer for its full lifetime while a later mutation publishes a
// replacement under the manager lock.
func (rm *roleManager) policyEngine() *policy.Engine {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.pe
}

func (rm *roleManager) catalogSnapshot() *catalog.Catalog {
	if rm == nil {
		return nil
	}
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.cat
}

func (s *demoServer) policyCatalogSnapshot() (*policy.Engine, *catalog.Catalog) {
	if s == nil || s.rt == nil {
		return nil, nil
	}
	if rm := s.rt.roleMgr; rm != nil {
		rm.mu.RLock()
		pe, cat := rm.pe, rm.cat
		rm.mu.RUnlock()
		if pe != nil {
			return pe, cat
		}
	}
	return s.rt.pe, s.rt.cat
}

func (s *demoServer) catalogSnapshot() *catalog.Catalog {
	if s == nil || s.rt == nil {
		return nil
	}
	if s.rt.roleMgr != nil {
		return s.rt.roleMgr.catalogSnapshot()
	}
	return s.rt.cat
}

func (rm *roleManager) findRole(name string) *policy.Role {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	for i := range rm.roles {
		if rm.roles[i].Name == name {
			cp := rm.roles[i]
			return &cp
		}
	}
	return nil
}

// --- HTTP handlers ---

func (s *demoServer) handleAdminRoles(w http.ResponseWriter, r *http.Request) {
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "role manager unavailable", http.StatusServiceUnavailable)
		return
	}

	// Extract role name from path if present.
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/roles")
	path = strings.TrimPrefix(path, "/")
	if (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete) &&
		s.rt.roleMgr.catalogSnapshot() == nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}

	switch {
	case r.Method == http.MethodGet && path == "":
		s.handleListRoles(w, r)
	case r.Method == http.MethodGet && path != "":
		s.handleGetRole(w, r, path)
	case r.Method == http.MethodPost && path == "":
		s.handleCreateRole(w, r)
	case r.Method == http.MethodPut && path != "":
		s.handleUpdateRole(w, r, path)
	case r.Method == http.MethodDelete && path != "":
		s.handleDeleteRole(w, r, path)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// tenantFromRolesRequest extracts the tenant_id from query params.
// Falls back to "meridian" (demo tenant) if not provided.
func tenantFromRolesRequest(r *http.Request) string {
	if t := strings.TrimSpace(r.URL.Query().Get("tenant_id")); t != "" {
		return t
	}
	return "meridian"
}

func (s *demoServer) handleListRoles(w http.ResponseWriter, r *http.Request) {
	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	roles := rm.getRolesForTenant(tenantID)
	dtos := make([]adminRoleDTO, len(roles))
	for i := range roles {
		dtos[i] = roleToDTO(&roles[i])
	}
	writeJSON(w, 200, dtos)
}

func (s *demoServer) handleGetRole(w http.ResponseWriter, r *http.Request, name string) {
	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	role := rm.findTenantRole(tenantID, name)
	if role == nil {
		http.Error(w, "role not found", 404)
		return
	}
	writeJSON(w, 200, roleToDTO(role))
}

func (s *demoServer) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var dto adminRoleDTO
	if err := decodeRequestJSON(r, &dto); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	if dto.Name == "" {
		http.Error(w, "name required", 400)
		return
	}

	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.findTenantRole(tenantID, dto.Name) != nil {
		http.Error(w, "role already exists", http.StatusConflict)
		return
	}

	role := dtoToRole(dto)
	roles := append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
	roles = append(roles, role)
	if tenantID == "" || tenantID == "meridian" {
		if err := rm.applyDemoRolesLocked(r.Context(), roles); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, 201, roleToDTO(&rm.roles[len(rm.roles)-1]))
	} else {
		if err := rm.applyTenantRolesLocked(r.Context(), tenantID, roles); err != nil {
			writeRoleMutationError(w, err)
			return
		}
		stored := rm.getRolesForTenant(tenantID)
		writeJSON(w, 201, roleToDTO(&stored[len(stored)-1]))
	}
}

func (s *demoServer) handleUpdateRole(w http.ResponseWriter, r *http.Request, name string) {
	var dto adminRoleDTO
	if err := decodeRequestJSON(r, &dto); err != nil {
		http.Error(w, "bad json", 400)
		return
	}

	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	updated := dtoToRole(dto)
	updated.Name = name

	// Replace by name in the tenant's list. findTenantRole (used before) could
	// return a pointer into an UNCACHED defaults slice for a provisioned tenant,
	// so mutating through that pointer alone was silently discarded. Fetch,
	// replace, and (for provisioned tenants) persist via setRolesForTenant.
	roles := append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
	idx := -1
	for i := range roles {
		if roles[i].Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		http.Error(w, "role not found", 404)
		return
	}
	roles[idx] = updated

	if tenantID == "" || tenantID == "meridian" {
		if err := rm.applyDemoRolesLocked(r.Context(), roles); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else {
		if err := rm.applyTenantRolesLocked(r.Context(), tenantID, roles); err != nil {
			writeRoleMutationError(w, err)
			return
		}
	}
	writeJSON(w, 200, roleToDTO(&updated))
}

func (s *demoServer) handleDeleteRole(w http.ResponseWriter, r *http.Request, name string) {
	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	current := rm.getRolesForTenant(tenantID)
	idx := -1
	for i := range current {
		if current[i].Name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		http.Error(w, "role not found", 404)
		return
	}
	if len(current) == 1 {
		http.Error(w, "cannot delete the tenant's final policy role", http.StatusConflict)
		return
	}

	roles := make([]policy.Role, 0, len(current)-1)
	roles = append(roles, current[:idx]...)
	roles = append(roles, current[idx+1:]...)
	if tenantID == "" || tenantID == "meridian" {
		if err := rm.applyDemoRolesLocked(r.Context(), roles); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else {
		if err := rm.applyTenantRolesLocked(r.Context(), tenantID, roles); err != nil {
			writeRoleMutationError(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *demoServer) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "role manager unavailable", http.StatusServiceUnavailable)
		return
	}
	rm := s.rt.roleMgr
	if rm.catalogSnapshot() == nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if err := rm.applyDemoRolesLocked(r.Context(), append([]policy.Role(nil), rm.roles...)); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "reloaded"})
}

func (s *demoServer) handleAdminReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "role manager unavailable", http.StatusServiceUnavailable)
		return
	}
	rm := s.rt.roleMgr
	if rm.catalogSnapshot() == nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if tenantID != "" && tenantID != "meridian" {
		// Provisioned tenant — reset to default department roles.
		if err := rm.applyTenantRolesLocked(r.Context(), tenantID, defaultTenantRoles()); err != nil {
			writeRoleMutationError(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "reset to defaults"})
		return
	}

	// Demo tenant — reset from seed YAML.
	rs, err := policy.LoadRoleSet(r.Context(), bytes.NewReader(rm.seedYAML))
	if err != nil {
		http.Error(w, "reset failed: "+err.Error(), 500)
		return
	}
	if err := rm.applyDemoRolesLocked(r.Context(), rs.RolesSlice()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "reset to seed defaults"})
}

func (s *demoServer) handleAdminCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cat := s.catalogSnapshot()
	if cat == nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, 200, buildCatalogDTO(cat))
}

// GET/PUT /api/admin/enforcement-mode?tenant_id=... — get or set the enforcement mode for all tenant roles.
func (s *demoServer) handleAdminEnforcementMode(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		tenantID = "meridian"
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "role manager unavailable", http.StatusServiceUnavailable)
		return
	}
	rm := s.rt.roleMgr

	if r.Method == http.MethodGet {
		rm.mu.RLock()
		roles := rm.getRolesForTenant(tenantID)
		roleModes := make(map[string]int)
		for _, rl := range roles {
			mode := string(rl.Perms.Mode)
			if mode == "" {
				mode = "unset"
			}
			roleModes[mode]++
		}
		rm.mu.RUnlock()
		mode := "unconfigured"
		if len(roleModes) == 1 {
			for configuredMode := range roleModes {
				mode = configuredMode
			}
		} else if len(roleModes) > 1 {
			mode = "mixed"
		}
		writeJSON(w, 200, map[string]any{"mode": mode, "role_modes": roleModes})
		return
	}

	if r.Method == http.MethodPut {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		if req.Mode != "monitor" && req.Mode != "block" {
			http.Error(w, "mode must be monitor or block", 400)
			return
		}
		rm.mu.Lock()
		if rm.cat == nil {
			rm.mu.Unlock()
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		roles := append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
		if len(roles) == 0 {
			rm.mu.Unlock()
			http.Error(w, "tenant has no policy roles to update", http.StatusConflict)
			return
		}
		for i := range roles {
			roles[i].Perms.Mode = tenant.Mode(req.Mode)
		}
		if tenantID == "" || tenantID == "meridian" {
			if err := rm.applyDemoRolesLocked(r.Context(), roles); err != nil {
				rm.mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		} else {
			if err := rm.applyTenantRolesLocked(r.Context(), tenantID, roles); err != nil {
				rm.mu.Unlock()
				writeRoleMutationError(w, err)
				return
			}
		}
		rm.mu.Unlock()
		writeJSON(w, 200, map[string]string{"status": "ok", "mode": req.Mode})
		return
	}

	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// GET /api/admin/managed-rules — returns the built-in detection rules for the rules dashboard.
func (s *demoServer) handleAdminManagedRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rs := builtin.MustLoad()
	type ruleDTO struct {
		ID       string `json:"id"`
		Category string `json:"category"`
		Severity string `json:"severity"`
		Pattern  string `json:"pattern"`
	}
	sevName := func(s rules.Severity) string {
		switch s {
		case rules.SevLow:
			return "low"
		case rules.SevMedium:
			return "med"
		case rules.SevHigh:
			return "high"
		case rules.SevCritical:
			return "critical"
		default:
			return "med"
		}
	}
	out := make([]ruleDTO, len(rs.Rules))
	for i, r := range rs.Rules {
		out[i] = ruleDTO{
			ID:       r.ID,
			Category: string(r.Category),
			Severity: sevName(r.Severity),
			Pattern:  r.Pattern,
		}
	}
	writeJSON(w, 200, out)
}

func (s *demoServer) handleAdminOPAPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		http.Error(w, "tenant_id is required", http.StatusBadRequest)
		return
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "role manager unavailable", http.StatusServiceUnavailable)
		return
	}
	rm := s.rt.roleMgr
	rm.mu.RLock()
	roles := append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
	cat := rm.cat
	rm.mu.RUnlock()
	if cat == nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}

	data, err := policy.GenerateOPAData(roles, cat)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rego_template": policy.RegoTemplate(),
		"role_data":     json.RawMessage(data),
		"role_count":    len(roles),
		"engine":        "Open Policy Agent (OPA)",
		"pattern":       "data-driven (fixed Rego + JSON data document)",
	})
}

func (s *demoServer) handleAdminAISuggest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		http.Error(w, "tenant_id is required", http.StatusBadRequest)
		return
	}
	if s.rt == nil || s.rt.roleMgr == nil {
		http.Error(w, "assistant configuration unavailable", http.StatusServiceUnavailable)
		return
	}
	mode := s.rt.Mode()
	if s.rt.realUp == nil && s.rt.OpenAIUpstream() == nil {
		http.Error(w, "WebCook Gateway Assistant requires an LLM provider (configure in onboarding or set AIFW_DEMO_ANTHROPIC_KEY)", http.StatusConflict)
		return
	}

	var req struct {
		Message string `json:"message"`
		Lang    string `json:"lang"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		http.Error(w, "message required", 400)
		return
	}
	if len(req.Message) > 16<<10 {
		http.Error(w, "message is too long", http.StatusBadRequest)
		return
	}

	// Ground suggestions only in the authorized tenant's configuration.
	rm := s.rt.roleMgr
	rm.mu.RLock()
	cat := rm.cat
	tenantRoles := append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
	rm.mu.RUnlock()
	if cat == nil {
		http.Error(w, "assistant configuration unavailable", http.StatusServiceUnavailable)
		return
	}
	catDTO := buildCatalogDTO(cat)
	catJSON, _ := json.MarshalIndent(catDTO, "", "  ")
	currentRoles := make([]adminRoleDTO, len(tenantRoles))
	for i := range tenantRoles {
		currentRoles[i] = roleToDTO(&tenantRoles[i])
	}
	rolesJSON, _ := json.MarshalIndent(currentRoles, "", "  ")

	employeeCount := 0
	if tenantID == demoTenant {
		employeeCount = len(s.rt.employees)
	}

	system := fmt.Sprintf(`You are the WebCook Gateway Assistant — a helpful product expert for the WebCook (WCF) AI Firewall & Gateway platform.

YOU CAN HELP WITH:
- **Product questions**: What is WebCook Gateway? How does it work? What features does it have?
- **Setup & configuration**: How to enroll devices, configure roles, set up policies, install clients
- **Role design**: Creating and adjusting RBAC roles for AI access control
- **Troubleshooting**: Why events aren't showing, how to check device connectivity, etc.

PRODUCT OVERVIEW:
WebCook Gateway is an AI firewall that enforces role-based access control (RBAC) on every AI request. It supports:
- Browser extension and desktop client for intercepting AI traffic
- Real-time DLP scanning (PII, secrets, prompt injection detection)
- Role-based enforcement (block, monitor, or allow per role)
- Fleet management with device enrollment via App ID
- Dashboard with audit trail, compliance reporting, and analytics
- Multiple AI providers (Anthropic, OpenAI, custom endpoints)

DASHBOARD PAGES — use markdown links to help users navigate:
- [Rules & enforcement](?view=rules) — configure tenant enforcement mode and review managed rules
- [Roles](?view=roles) — manage RBAC roles (models, tools, budgets, PII policy)
- [OPA Policies](?view=policies) — inspect the generated Rego template and tenant role data
- [Fleet & devices](?view=devices) — enrolled devices, connectivity, client versions
- [Audit events](?view=events) — full event log with filtering
- [Overview dashboard](?view=overview) — charts, stats, recent activity
- [Users](?view=users) — review presentation risk and activity records
- [AI Playground](?view=playground) — test prompts against current policy
- [Activity log](?view=activity) — detailed activity timeline
- [Employees](?view=employees) — review the seeded demo directory and roles

When relevant, include these links in your answers so the user can navigate directly. Use the markdown format [link text](?view=xxx). Keep answers practical and actionable.

CURRENT CONFIGURATION:
Tenant: %s
Employees: %d
Current roles (%d): %s
Available catalog: %s

WHEN ASKED TO CREATE/MODIFY A ROLE, respond with:
1. A brief explanation of what the role should do.
2. A JSON block with these fields:
`+"```json"+`
{
  "name": "snake_case_role_name",
  "sensitive": false,
  "tools_allow": ["tool.name"],
  "tools_deny": ["tool.name"],
  "topics_deny": ["topic_id"],
  "models_allow": ["claude-sonnet-4-5"],
  "tokens_per_day": 50000,
  "requests_per_minute": 30,
  "pii_policy": "redact",
  "mode": "block"
}
`+"```"+`

For general questions, respond conversationally and concisely. Keep answers practical and actionable.`,
		tenantID, employeeCount,
		len(currentRoles), string(rolesJSON),
		string(catJSON))

	var txt string
	var err error
	if (mode == modeOpenAI || mode == modeCustom) && s.rt.openaiUp != nil {
		txt, err = s.rt.openaiUp.completeWithSystem(r.Context(), system, req.Message, req.Lang)
	} else if s.rt.realUp != nil {
		txt, err = s.rt.realUp.completeWithSystem(r.Context(), remoteIPOf(r), system, req.Message, req.Lang)
	} else {
		err = fmt.Errorf("no LLM provider configured")
	}
	if err != nil {
		// Never surface a raw upstream error to the UI.
		msg := "The AI assistant is temporarily unavailable. Please try again."
		if req.Lang == "ru" {
			msg = "ИИ-ассистент временно недоступен. Попробуйте ещё раз."
		}
		writeJSON(w, 200, map[string]string{"error": msg})
		return
	}

	writeJSON(w, 200, map[string]string{"suggestion": txt})
}

// dtoToRole converts an admin DTO back to a policy.Role for storage.
func dtoToRole(dto adminRoleDTO) policy.Role {
	return policy.Role{
		Name:      dto.Name,
		Sensitive: dto.Sensitive,
		Perms: policy.Permissions{
			Models:     policy.ListRule{Allow: nonNilS(dto.ModelsAllow)},
			Tools:      policy.ListRule{Allow: nonNilS(dto.ToolsAllow), Deny: nonNilS(dto.ToolsDeny)},
			DataScopes: policy.ScopeRule{Allow: nonNilS(dto.ScopesAllow), Deny: nonNilS(dto.ScopesDeny)},
			Topics:     policy.TopicRule{Deny: nonNilS(dto.TopicsDeny)},
			Budgets: policy.Budgets{
				TokensPerDay:      dto.TokensDay,
				RequestsPerMinute: dto.RPM,
			},
			PIIPolicy: tenant.PIIPolicy(dto.PIIPolicy),
			Mode:      tenant.Mode(dto.Mode),
		},
	}
}
