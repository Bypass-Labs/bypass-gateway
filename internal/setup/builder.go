package setup

import (
	"fmt"
	"strings"
	"sync"
)

type ToolDef struct {
	Name          string   `json:"name" yaml:"name"`
	Description   string   `json:"description" yaml:"description"`
	SideEffect    string   `json:"side_effect" yaml:"side_effect"`
	Risk          string   `json:"risk" yaml:"risk"`
	TouchesScopes []string `json:"touches_scopes" yaml:"touches_scopes"`
}

type ScopeDef struct {
	Pattern        string `json:"pattern" yaml:"pattern"`
	Classification string `json:"classification" yaml:"classification"`
	PII            bool   `json:"pii" yaml:"pii"`
}

type TopicDef struct {
	ID          string `json:"id" yaml:"id"`
	Description string `json:"description" yaml:"description"`
}

type RoleDef struct {
	Name           string   `json:"name" yaml:"name"`
	ToolsAllow     []string `json:"tools_allow" yaml:"tools_allow"`
	ToolsDeny      []string `json:"tools_deny" yaml:"tools_deny"`
	ScopesAllow    []string `json:"scopes_allow" yaml:"scopes_allow"`
	ScopesDeny     []string `json:"scopes_deny" yaml:"scopes_deny"`
	TopicsDeny     []string `json:"topics_deny" yaml:"topics_deny"`
	TokensPerDay   int      `json:"tokens_per_day" yaml:"tokens_per_day"`
	RequestsPerMin int      `json:"requests_per_min" yaml:"requests_per_min"`
	PIIPolicy      string   `json:"pii_policy" yaml:"pii_policy"`
}

type IdentityDef struct {
	Method   string   `json:"method" yaml:"method"`
	Issuers  []string `json:"issuers,omitempty" yaml:"issuers,omitempty"`
	Audience string   `json:"audience,omitempty" yaml:"audience,omitempty"`
	JWKSURLs []string `json:"jwks_urls,omitempty" yaml:"jwks_urls,omitempty"`
}

type APIKeyDef struct {
	ID    string   `json:"id" yaml:"id"`
	Sub   string   `json:"sub" yaml:"sub"`
	Roles []string `json:"roles" yaml:"roles"`
}

type SetupMetadata struct {
	CompanyName string   `json:"company_name"`
	Industry    string   `json:"industry"`
	Compliance  []string `json:"compliance"`
}

type BuilderSnapshot struct {
	Tenant   string        `json:"tenant"`
	Tools    []ToolDef     `json:"tools"`
	Scopes   []ScopeDef    `json:"scopes"`
	Topics   []TopicDef    `json:"topics"`
	Roles    []RoleDef     `json:"roles"`
	Identity IdentityDef   `json:"identity"`
	APIKeys  []APIKeyDef   `json:"api_keys"`
	Metadata SetupMetadata `json:"metadata"`
}

type ConfigBuilder struct {
	mu       sync.Mutex
	tenant   string
	Tools    []ToolDef
	Scopes   []ScopeDef
	Topics   []TopicDef
	Roles    []RoleDef
	Identity IdentityDef
	APIKeys  []APIKeyDef
	Metadata SetupMetadata
}

func NewConfigBuilder(tenant string) *ConfigBuilder {
	return &ConfigBuilder{tenant: tenant}
}

func (b *ConfigBuilder) AddTool(t ToolDef) error {
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("tool name cannot be empty")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.Tools {
		if existing.Name == t.Name {
			return fmt.Errorf("tool %q already exists", t.Name)
		}
	}
	b.Tools = append(b.Tools, t)
	return nil
}

func (b *ConfigBuilder) AddScope(s ScopeDef) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.Scopes {
		if existing.Pattern == s.Pattern {
			return fmt.Errorf("scope pattern %q already exists", s.Pattern)
		}
	}
	b.Scopes = append(b.Scopes, s)
	return nil
}

func (b *ConfigBuilder) AddTopic(t TopicDef) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.Topics {
		if existing.ID == t.ID {
			return fmt.Errorf("topic %q already exists", t.ID)
		}
	}
	b.Topics = append(b.Topics, t)
	return nil
}

func (b *ConfigBuilder) AddRole(r RoleDef) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.Roles {
		if existing.Name == r.Name {
			return fmt.Errorf("role %q already exists", r.Name)
		}
	}
	b.Roles = append(b.Roles, r)
	return nil
}

func (b *ConfigBuilder) SetIdentity(i IdentityDef) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Identity = i
	return nil
}

func (b *ConfigBuilder) AddAPIKey(k APIKeyDef) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.APIKeys {
		if existing.ID == k.ID {
			return fmt.Errorf("api key %q already exists", k.ID)
		}
	}
	b.APIKeys = append(b.APIKeys, k)
	return nil
}

// GetConfig returns a deep copy of the current builder state.
func (b *ConfigBuilder) GetConfig() BuilderSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()

	snap := BuilderSnapshot{
		Tenant:   b.tenant,
		Identity: b.Identity,
		Metadata: b.Metadata,
	}

	if len(b.Tools) > 0 {
		snap.Tools = make([]ToolDef, len(b.Tools))
		for i, t := range b.Tools {
			cp := t
			if len(t.TouchesScopes) > 0 {
				cp.TouchesScopes = append([]string(nil), t.TouchesScopes...)
			}
			snap.Tools[i] = cp
		}
	}

	if len(b.Scopes) > 0 {
		snap.Scopes = make([]ScopeDef, len(b.Scopes))
		copy(snap.Scopes, b.Scopes)
	}

	if len(b.Topics) > 0 {
		snap.Topics = make([]TopicDef, len(b.Topics))
		copy(snap.Topics, b.Topics)
	}

	if len(b.Roles) > 0 {
		snap.Roles = make([]RoleDef, len(b.Roles))
		for i, r := range b.Roles {
			cp := r
			cp.ToolsAllow = append([]string(nil), r.ToolsAllow...)
			cp.ToolsDeny = append([]string(nil), r.ToolsDeny...)
			cp.ScopesAllow = append([]string(nil), r.ScopesAllow...)
			cp.ScopesDeny = append([]string(nil), r.ScopesDeny...)
			cp.TopicsDeny = append([]string(nil), r.TopicsDeny...)
			snap.Roles[i] = cp
		}
	}

	if len(b.APIKeys) > 0 {
		snap.APIKeys = make([]APIKeyDef, len(b.APIKeys))
		for i, k := range b.APIKeys {
			cp := k
			cp.Roles = append([]string(nil), k.Roles...)
			snap.APIKeys[i] = cp
		}
	}

	// Deep copy identity slices.
	snap.Identity.Issuers = append([]string(nil), b.Identity.Issuers...)
	snap.Identity.JWKSURLs = append([]string(nil), b.Identity.JWKSURLs...)

	if len(b.Metadata.Compliance) > 0 {
		snap.Metadata.Compliance = append([]string(nil), b.Metadata.Compliance...)
	}

	return snap
}
