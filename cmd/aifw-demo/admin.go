// admin.go — role management admin API for the Acme Fintech demo.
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
// All changes take effect on the NEXT request — the OPA evaluator is
// recompiled and atomically swapped without restart.
package main

import (
	"bytes"
	"context"
	"encoding/json"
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
			Topics:     policy.TopicRule{Deny: []string{"mnpi", "legal_advice"}},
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
			Topics:     policy.TopicRule{Deny: []string{"mnpi", "competitor_intel"}},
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

// initTenantRoles creates default roles for a tenant with the enforcement mode
// chosen during onboarding. Must be called under mu.Lock.
func (rm *roleManager) initTenantRoles(tenantID, enforcementMode string) {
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
	rm.setRolesForTenant(tenantID, roles)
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

// reloadOPA regenerates the OPA data document from current roles and
// recompiles the evaluator. Must be called under mu.Lock.
func (rm *roleManager) reloadOPA(ctx context.Context) error {
	data, err := policy.GenerateOPAData(rm.roles, rm.cat)
	if err != nil {
		return fmt.Errorf("admin: generate opa data: %w", err)
	}
	opa, err := policy.CompileOPA(ctx, data)
	if err != nil {
		return fmt.Errorf("admin: compile opa: %w", err)
	}
	rm.opa = opa
	return nil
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
	if s.rt.roleMgr == nil {
		http.Error(w, "role manager not initialized", 500)
		return
	}

	// Extract role name from path if present.
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/roles")
	path = strings.TrimPrefix(path, "/")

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
		http.Error(w, "method not allowed", 405)
	}
}

// tenantFromRolesRequest extracts the tenant_id from query params.
// Falls back to "meridian" (demo tenant) if not provided.
func tenantFromRolesRequest(r *http.Request) string {
	if t := r.URL.Query().Get("tenant_id"); t != "" {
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
	if err := json.NewDecoder(r.Body).Decode(&dto); err != nil {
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
		http.Error(w, "role already exists", 409)
		return
	}

	role := dtoToRole(dto)
	if tenantID == "" || tenantID == "meridian" {
		rm.roles = append(rm.roles, role)
		if err := rm.reloadOPA(r.Context()); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, 201, roleToDTO(&rm.roles[len(rm.roles)-1]))
	} else {
		roles := rm.getRolesForTenant(tenantID)
		roles = append(roles, role)
		rm.setRolesForTenant(tenantID, roles)
		writeJSON(w, 201, roleToDTO(&roles[len(roles)-1]))
	}
}

func (s *demoServer) handleUpdateRole(w http.ResponseWriter, r *http.Request, name string) {
	var dto adminRoleDTO
	if err := json.NewDecoder(r.Body).Decode(&dto); err != nil {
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
	roles := rm.getRolesForTenant(tenantID)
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
		// getRolesForTenant returned the live rm.roles slice, so the assignment
		// above already persisted; reload OPA for the enforced tenant.
		if err := rm.reloadOPA(r.Context()); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	} else {
		rm.setRolesForTenant(tenantID, roles)
	}
	writeJSON(w, 200, roleToDTO(&updated))
}

func (s *demoServer) handleDeleteRole(w http.ResponseWriter, r *http.Request, name string) {
	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	roles := rm.getRolesForTenant(tenantID)
	idx := -1
	for i := range roles {
		if roles[i].Name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		http.Error(w, "role not found", 404)
		return
	}

	roles = append(roles[:idx], roles[idx+1:]...)
	if tenantID == "" || tenantID == "meridian" {
		rm.roles = roles
		if err := rm.reloadOPA(r.Context()); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	} else {
		rm.setRolesForTenant(tenantID, roles)
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *demoServer) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	rm := s.rt.roleMgr
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if err := rm.reloadOPA(r.Context()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "reloaded"})
}

func (s *demoServer) handleAdminReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	rm := s.rt.roleMgr
	tenantID := tenantFromRolesRequest(r)
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if tenantID != "" && tenantID != "meridian" {
		// Provisioned tenant — reset to default department roles.
		rm.setRolesForTenant(tenantID, defaultTenantRoles())
		writeJSON(w, 200, map[string]string{"status": "reset to defaults"})
		return
	}

	// Demo tenant — reset from seed YAML.
	rs, err := policy.LoadRoleSet(r.Context(), bytes.NewReader(rm.seedYAML))
	if err != nil {
		http.Error(w, "reset failed: "+err.Error(), 500)
		return
	}
	rm.roles = make([]policy.Role, len(rs.RolesSlice()))
	copy(rm.roles, rs.RolesSlice())

	if err := rm.reloadOPA(r.Context()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "reset to seed defaults"})
}

func (s *demoServer) handleAdminCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	writeJSON(w, 200, buildCatalogDTO(s.rt.cat))
}

// GET/PUT /api/admin/enforcement-mode?tenant_id=... — get or set the enforcement mode for all tenant roles.
func (s *demoServer) handleAdminEnforcementMode(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		tenantID = "meridian"
	}
	rm := s.rt.roleMgr

	if r.Method == http.MethodGet {
		rm.mu.RLock()
		roles := rm.getRolesForTenant(tenantID)
		mode := "monitor"
		for _, rl := range roles {
			if string(rl.Perms.Mode) == "block" {
				mode = "block"
				break
			}
		}
		rm.mu.RUnlock()
		writeJSON(w, 200, map[string]string{"mode": mode})
		return
	}

	if r.Method == http.MethodPut {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		if req.Mode != "monitor" && req.Mode != "block" {
			http.Error(w, "mode must be monitor or block", 400)
			return
		}
		rm.mu.Lock()
		roles := rm.getRolesForTenant(tenantID)
		for i := range roles {
			roles[i].Perms.Mode = tenant.Mode(req.Mode)
		}
		rm.setRolesForTenant(tenantID, roles)
		rm.mu.Unlock()
		writeJSON(w, 200, map[string]string{"status": "ok", "mode": req.Mode})
		return
	}

	http.Error(w, "method not allowed", 405)
}

// GET /api/admin/managed-rules — returns the built-in detection rules for the rules dashboard.
func (s *demoServer) handleAdminManagedRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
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
		http.Error(w, "method not allowed", 405)
		return
	}
	rm := s.rt.roleMgr
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	data, err := policy.GenerateOPAData(rm.roles, rm.cat)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]any{
		"rego_template": policy.RegoTemplate(),
		"role_data":     json.RawMessage(data),
		"role_count":    len(rm.roles),
		"engine":        "Open Policy Agent (OPA)",
		"pattern":       "data-driven (fixed Rego + JSON data document)",
	})
}

func (s *demoServer) handleAdminAISuggest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	mode := s.rt.Mode()
	if s.rt.realUp == nil && s.rt.OpenAIUpstream() == nil {
		http.Error(w, "WebCook Gateway Assistant requires an LLM provider (configure in onboarding or set AIFW_DEMO_ANTHROPIC_KEY)", 409)
		return
	}

	var req struct {
		Message string `json:"message"`
		Lang    string `json:"lang"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	if req.Message == "" {
		http.Error(w, "message required", 400)
		return
	}

	catDTO := buildCatalogDTO(s.rt.cat)
	catJSON, _ := json.MarshalIndent(catDTO, "", "  ")

	// Current roles + employees give the assistant real context to ground
	// its suggestions in this organization.
	rm := s.rt.roleMgr
	rm.mu.RLock()
	currentRoles := make([]adminRoleDTO, len(rm.roles))
	for i := range rm.roles {
		currentRoles[i] = roleToDTO(&rm.roles[i])
	}
	rm.mu.RUnlock()
	rolesJSON, _ := json.MarshalIndent(currentRoles, "", "  ")

	empSummary := ""
	for _, e := range s.rt.employees {
		empSummary += fmt.Sprintf("- %s (%s) — %s, %s department, role: %s\n",
			e.FullName, e.Slug, e.Title, e.Department, e.Role)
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
- [Rules & enforcement](?view=rules) — configure enforcement mode, toggle DLP rules
- [Roles](?view=roles) — manage RBAC roles (models, tools, budgets, PII policy)
- [OPA Policies](?view=policies) — write and deploy custom Rego policies
- [Fleet & devices](?view=devices) — enrolled devices, connectivity, client versions
- [Audit events](?view=events) — full event log with filtering
- [Overview dashboard](?view=overview) — charts, stats, recent activity
- [Users](?view=users) — manage user access and assignments
- [AI Playground](?view=playground) — test prompts against current policy
- [Activity log](?view=activity) — detailed activity timeline
- [Employees](?view=employees) — employee directory and role assignments

When relevant, include these links in your answers so the user can navigate directly. Use the markdown format [link text](?view=xxx). Keep answers practical and actionable.

CURRENT CONFIGURATION:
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
		len(s.rt.employees),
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
