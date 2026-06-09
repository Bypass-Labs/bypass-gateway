// policy_store.go — in-memory policy store for org enforcement rules.
package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// PolicyType is the kind of enforcement rule.
type PolicyType string

const (
	PolicyBlockProvider PolicyType = "block_provider"
	PolicyBlockContent  PolicyType = "block_content"
)

// OrgPolicy is a single enforcement rule.
type OrgPolicy struct {
	ID        string     `json:"id"`
	TenantID  string     `json:"tenant_id"`
	Type      PolicyType `json:"type"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`

	// block_provider fields.
	Provider string `json:"provider,omitempty"` // "Anthropic", "OpenAI", etc.
	Host     string `json:"host,omitempty"`     // "api.anthropic.com"
	Model    string `json:"model,omitempty"`    // "claude-3-opus-*"

	// block_content fields.
	ContentRule string `json:"content_rule,omitempty"` // "ssn", "credit_card", "api_key", "custom"
	Pattern     string `json:"pattern,omitempty"`      // regex for custom rules
	Label       string `json:"label,omitempty"`        // display name ("SSN", "API Keys", etc.)
}

// PolicyStore is a thread-safe in-memory store for org policies.
type PolicyStore struct {
	mu       sync.RWMutex
	policies map[string]*OrgPolicy // id → policy
}

func NewPolicyStore() *PolicyStore {
	return &PolicyStore{
		policies: make(map[string]*OrgPolicy),
	}
}

// Create adds a new policy.
func (ps *PolicyStore) Create(p *OrgPolicy) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p.ID = uuid.New().String()[:8]
	p.CreatedAt = time.Now()
	p.UpdatedAt = time.Now()
	ps.policies[p.ID] = p
}

// Update modifies an existing policy.
func (ps *PolicyStore) Update(id string, enabled bool) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p, ok := ps.policies[id]
	if !ok {
		return false
	}
	p.Enabled = enabled
	p.UpdatedAt = time.Now()
	return true
}

// Delete removes a policy.
func (ps *PolicyStore) Delete(id string) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	_, ok := ps.policies[id]
	if ok {
		delete(ps.policies, id)
	}
	return ok
}

// ListByTenant returns all policies for a tenant, sorted by creation time.
func (ps *PolicyStore) ListByTenant(tenantID string) []OrgPolicy {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	var out []OrgPolicy
	for _, p := range ps.policies {
		if p.TenantID == tenantID {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// ActiveByTenant returns only enabled policies for a tenant.
func (ps *PolicyStore) ActiveByTenant(tenantID string) []OrgPolicy {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	var out []OrgPolicy
	for _, p := range ps.policies {
		if p.TenantID == tenantID && p.Enabled {
			out = append(out, *p)
		}
	}
	return out
}

// --- HTTP handlers ---

// handleAdminPolicies handles CRUD for org policies.
// GET  /api/admin/policies?tenant_id=...  — list all
// POST /api/admin/policies                — create
// PUT  /api/admin/policies?id=...         — update (enable/disable)
// DELETE /api/admin/policies?id=...       — delete
func (s *demoServer) handleAdminPolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tenantID := r.URL.Query().Get("tenant_id")
		policies := s.rt.policyStore.ListByTenant(tenantID)
		if policies == nil {
			policies = []OrgPolicy{}
		}
		writeJSON(w, 200, map[string]any{"policies": policies})

	case http.MethodPost:
		var req struct {
			TenantID    string `json:"tenant_id"`
			Type        string `json:"type"`
			Provider    string `json:"provider,omitempty"`
			Host        string `json:"host,omitempty"`
			Model       string `json:"model,omitempty"`
			ContentRule string `json:"content_rule,omitempty"`
			Pattern     string `json:"pattern,omitempty"`
			Label       string `json:"label,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		if req.TenantID == "" || req.Type == "" {
			writeJSON(w, 400, map[string]string{"error": "tenant_id and type are required"})
			return
		}

		p := &OrgPolicy{
			TenantID:    req.TenantID,
			Type:        PolicyType(req.Type),
			Enabled:     true,
			Provider:    req.Provider,
			Host:        req.Host,
			Model:       req.Model,
			ContentRule: req.ContentRule,
			Pattern:     req.Pattern,
			Label:       req.Label,
		}

		// Set label defaults for built-in content rules.
		if p.Type == PolicyBlockContent && p.Label == "" {
			switch p.ContentRule {
			case "ssn":
				p.Label = "SSN"
			case "credit_card":
				p.Label = "Credit Card"
			case "api_key":
				p.Label = "API Key / Secret"
			default:
				p.Label = "Custom Pattern"
			}
		}

		s.rt.policyStore.Create(p)
		s.rt.logger.Info("policy_created", "id", p.ID, "tenant", p.TenantID, "type", p.Type)
		writeJSON(w, 200, map[string]any{"ok": true, "policy": p})

	case http.MethodPut:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, 400, map[string]string{"error": "id query param required"})
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		if !s.rt.policyStore.Update(id, req.Enabled) {
			writeJSON(w, 404, map[string]string{"error": "policy not found"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, 400, map[string]string{"error": "id query param required"})
			return
		}
		if !s.rt.policyStore.Delete(id) {
			writeJSON(w, 404, map[string]string{"error": "policy not found"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	default:
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

// handleClientPolicies returns active policies for a client's org.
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
	rec, ok := s.rt.orgRegistry.GetByAppID(appID)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	policies := s.rt.policyStore.ActiveByTenant(rec.TenantID)
	if policies == nil {
		policies = []OrgPolicy{}
	}
	writeJSON(w, 200, map[string]any{"policies": policies})
}
