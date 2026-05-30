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
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

// roleManager holds the mutable role state and the OPA evaluator.
// It wraps the immutable policy.Engine with a reload capability.
type roleManager struct {
	mu       sync.RWMutex
	roles    []policy.Role
	pe       *policy.Engine
	opa      *policy.OPAEvaluator
	cat      *catalog.Catalog
	seedYAML []byte // original roles.yaml for reset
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
	data, err := policy.GenerateOPAData(rm.roles)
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
	for i := range rm.roles {
		if rm.roles[i].Name == name {
			return &rm.roles[i]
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

func (s *demoServer) handleListRoles(w http.ResponseWriter, _ *http.Request) {
	rm := s.rt.roleMgr
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	dtos := make([]adminRoleDTO, len(rm.roles))
	for i := range rm.roles {
		dtos[i] = roleToDTO(&rm.roles[i])
	}
	writeJSON(w, 200, dtos)
}

func (s *demoServer) handleGetRole(w http.ResponseWriter, _ *http.Request, name string) {
	rm := s.rt.roleMgr
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	r := rm.findRole(name)
	if r == nil {
		http.Error(w, "role not found", 404)
		return
	}
	writeJSON(w, 200, roleToDTO(r))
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
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.findRole(dto.Name) != nil {
		http.Error(w, "role already exists", 409)
		return
	}

	role := dtoToRole(dto)
	rm.roles = append(rm.roles, role)

	if err := rm.reloadOPA(r.Context()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 201, roleToDTO(&rm.roles[len(rm.roles)-1]))
}

func (s *demoServer) handleUpdateRole(w http.ResponseWriter, r *http.Request, name string) {
	var dto adminRoleDTO
	if err := json.NewDecoder(r.Body).Decode(&dto); err != nil {
		http.Error(w, "bad json", 400)
		return
	}

	rm := s.rt.roleMgr
	rm.mu.Lock()
	defer rm.mu.Unlock()

	existing := rm.findRole(name)
	if existing == nil {
		http.Error(w, "role not found", 404)
		return
	}

	updated := dtoToRole(dto)
	updated.Name = name
	*existing = updated

	if err := rm.reloadOPA(r.Context()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, roleToDTO(existing))
}

func (s *demoServer) handleDeleteRole(w http.ResponseWriter, r *http.Request, name string) {
	rm := s.rt.roleMgr
	rm.mu.Lock()
	defer rm.mu.Unlock()

	idx := -1
	for i := range rm.roles {
		if rm.roles[i].Name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		http.Error(w, "role not found", 404)
		return
	}

	rm.roles = append(rm.roles[:idx], rm.roles[idx+1:]...)

	if err := rm.reloadOPA(r.Context()); err != nil {
		http.Error(w, err.Error(), 500)
		return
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
	rm.mu.Lock()
	defer rm.mu.Unlock()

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

func (s *demoServer) handleAdminOPAPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	rm := s.rt.roleMgr
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	data, err := policy.GenerateOPAData(rm.roles)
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
	if s.rt.realUp == nil {
		http.Error(w, "AI assistant requires AIFW_DEMO_ANTHROPIC_KEY", 409)
		return
	}

	var req struct {
		Message string `json:"message"`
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

	systemPrompt := fmt.Sprintf(`You are an AI Gateway role configuration assistant. You help non-technical administrators create and configure roles for their AI gateway.

Available tools in the catalog:
%s

Your job is to suggest a role configuration based on the user's description. Always respond with:
1. A brief explanation of what the role allows and why
2. A JSON block with the role configuration in this exact format:

`+"```json"+`
{
  "name": "role_name_snake_case",
  "sensitive": false,
  "tools_allow": ["tool.name1", "tool.name2"],
  "tools_deny": ["tool.name3"],
  "scopes_allow": ["scope:pattern:*"],
  "scopes_deny": ["scope:sensitive:*"],
  "topics_deny": ["topic_name"],
  "models_allow": ["gpt-4o-mini"],
  "tokens_per_day": 50000,
  "requests_per_minute": 30,
  "pii_policy": "redact",
  "mode": "block"
}
`+"```"+`

Be specific about WHY each tool is allowed or denied. Think about what data this role should and should NOT access. Default to least-privilege — deny unless there's a clear reason to allow.`, string(catJSON))

	txt, err := s.rt.realUp.complete(r.Context(), remoteIPOf(r), req.Message, "")
	if err != nil {
		http.Error(w, "AI error: "+err.Error(), 500)
		return
	}

	// Override the system prompt for the AI call.
	// Since complete() uses a hardcoded system prompt, we need to use
	// completeWithTools or build a one-off call. For simplicity, we'll
	// prepend the context to the user message.
	_ = systemPrompt
	// Build the full company context.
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

	contextedMessage := fmt.Sprintf(`You are an AI Gateway role configuration assistant for Acme Fintech.

ABOUT ACME FINTECH:
Acme Fintech is a 39-employee fintech startup. They use an AI Gateway to control which employees can access which AI tools and data. The gateway enforces role-based access control (RBAC) on every request before it reaches the LLM.

CURRENT EMPLOYEES (%d people):
%s

CURRENT ROLES (%d configured):
%s

AVAILABLE TOOLS, SCOPES, AND TOPICS IN THE CATALOG:
%s

YOUR JOB:
Help the administrator create or modify roles. You know this company — use the actual tool names, scope patterns, and topic IDs from the catalog above. When suggesting a role, think about:
- What department/function is this role for?
- What tools do they need for their daily work?
- What data should they NOT access (PII, payroll, prod databases)?
- What topics should be restricted (compensation, legal, etc.)?
- What's a reasonable token budget for this role?

IMPORTANT: Respond with a JSON block using EXACTLY these field names:
{
  "name": "snake_case_role_name",
  "sensitive": false,
  "tools_allow": ["tool.name"],
  "tools_deny": ["tool.name"],
  "scopes_allow": ["scope:pattern:*"],
  "scopes_deny": ["scope:pattern:*"],
  "topics_deny": ["topic_id"],
  "models_allow": ["gpt-4o-mini"],
  "tokens_per_day": 50000,
  "requests_per_minute": 30,
  "pii_policy": "redact",
  "mode": "block"
}

Only use tool names, scope patterns, and topic IDs that exist in the catalog. Default to least-privilege. Explain your reasoning briefly before the JSON block.

USER REQUEST: %s`,
		len(s.rt.employees), empSummary,
		len(currentRoles), string(rolesJSON),
		string(catJSON),
		req.Message)

	txt, err = s.rt.realUp.complete(r.Context(), remoteIPOf(r), contextedMessage, "")
	if err != nil {
		http.Error(w, "AI error: "+err.Error(), 500)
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
