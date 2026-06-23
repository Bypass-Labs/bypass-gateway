package setup

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// RenderSummary returns a human-readable text summary of the current config.
func (b *ConfigBuilder) RenderSummary() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var sb strings.Builder
	fmt.Fprintf(&sb, "Tenant: %s\n", b.tenant)
	fmt.Fprintf(&sb, "Identity: %s\n", b.Identity.Method)
	fmt.Fprintf(&sb, "Tools (%d):\n", len(b.Tools))
	for _, t := range b.Tools {
		fmt.Fprintf(&sb, "  - %s (%s, %s)\n", t.Name, t.SideEffect, t.Risk)
	}
	fmt.Fprintf(&sb, "Data Scopes (%d):\n", len(b.Scopes))
	for _, s := range b.Scopes {
		fmt.Fprintf(&sb, "  - %s [%s]\n", s.Pattern, s.Classification)
	}
	fmt.Fprintf(&sb, "Topics (%d):\n", len(b.Topics))
	for _, t := range b.Topics {
		fmt.Fprintf(&sb, "  - %s\n", t.ID)
	}
	fmt.Fprintf(&sb, "Roles (%d):\n", len(b.Roles))
	for _, r := range b.Roles {
		fmt.Fprintf(&sb, "  - %s (tokens/day: %d, req/min: %d, pii: %s)\n",
			r.Name, r.TokensPerDay, r.RequestsPerMin, r.PIIPolicy)
	}
	return sb.String()
}

// catalogYAML is the serialization form that matches catalog.Catalog's YAML tags exactly.
type catalogYAML struct {
	CatalogVersion int             `yaml:"catalog_version"`
	Tenant         string          `yaml:"tenant"`
	UpdatedAt      time.Time       `yaml:"updated_at"`
	UpdatedBy      string          `yaml:"updated_by"`
	Models         []catalogModel  `yaml:"models"`
	Tools          []catalogTool   `yaml:"tools"`
	DataScopes     []catalogScope  `yaml:"data_scopes"`
	Topics         []catalogTopic  `yaml:"topics"`
	IdentityAttrs  []catalogIDAttr `yaml:"identity_attributes"`
}

type catalogModel struct {
	ID       string   `yaml:"id"`
	Provider string   `yaml:"provider"`
	Tier     string   `yaml:"tier"`
	Tags     []string `yaml:"tags"`
}

type catalogTool struct {
	Name          string           `yaml:"name"`
	Description   string           `yaml:"description"`
	Source        string           `yaml:"source"`
	Arguments     []catalogToolArg `yaml:"arguments"`
	SideEffect    string           `yaml:"side_effect"`
	Risk          string           `yaml:"risk"`
	TouchesScopes []string         `yaml:"touches_scopes"`
	PIIExposure   string           `yaml:"pii_exposure"`
	Tags          []string         `yaml:"tags"`
	Notes         string           `yaml:"notes"`
}

type catalogToolArg struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Required bool     `yaml:"required"`
	Values   []string `yaml:"values"`
}

type catalogScope struct {
	Pattern        string `yaml:"pattern"`
	Classification string `yaml:"classification"`
	DerivedFrom    string `yaml:"derived_from"`
	PII            bool   `yaml:"pii"`
	SOXControlled  bool   `yaml:"sox_controlled"`
}

type catalogTopic struct {
	ID            string   `yaml:"id"`
	Description   string   `yaml:"description"`
	RelatedScopes []string `yaml:"related_scopes"`
}

type catalogIDAttr struct {
	Key     string   `yaml:"key"`
	Type    string   `yaml:"type"`
	Values  []string `yaml:"values"`
	Ordered bool     `yaml:"ordered"`
}

// RenderCatalogYAML produces a catalog YAML document that catalog.Load can parse.
func (b *ConfigBuilder) RenderCatalogYAML() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	c := catalogYAML{
		CatalogVersion: 1,
		Tenant:         b.tenant,
		UpdatedAt:      time.Now().UTC().Truncate(time.Second),
		UpdatedBy:      "setup-wizard",
		Models: []catalogModel{
			{ID: "gpt-4o-mini", Provider: "openai", Tier: "standard", Tags: []string{"default"}},
		},
		IdentityAttrs: []catalogIDAttr{},
	}

	for _, t := range b.Tools {
		se := t.SideEffect
		if se == "" {
			se = "read"
		}
		risk := t.Risk
		if risk == "" {
			risk = "low"
		}
		ct := catalogTool{
			Name:          t.Name,
			Description:   t.Description,
			Source:        "internal",
			Arguments:     []catalogToolArg{},
			SideEffect:    se,
			Risk:          risk,
			TouchesScopes: t.TouchesScopes,
			PIIExposure:   "none",
			Tags:          []string{},
			Notes:         "",
		}
		if ct.TouchesScopes == nil {
			ct.TouchesScopes = []string{}
		}
		c.Tools = append(c.Tools, ct)
	}
	if c.Tools == nil {
		c.Tools = []catalogTool{}
	}

	for _, s := range b.Scopes {
		cls := s.Classification
		if cls == "" {
			cls = "internal"
		}
		c.DataScopes = append(c.DataScopes, catalogScope{
			Pattern:        s.Pattern,
			Classification: cls,
			PII:            s.PII,
		})
	}
	if c.DataScopes == nil {
		c.DataScopes = []catalogScope{}
	}

	for _, t := range b.Topics {
		c.Topics = append(c.Topics, catalogTopic{
			ID:            t.ID,
			Description:   t.Description,
			RelatedScopes: []string{},
		})
	}
	if c.Topics == nil {
		c.Topics = []catalogTopic{}
	}

	return yaml.Marshal(c)
}

// rolesYAML is the serialization form matching policy.rawRoleSet.
type rolesYAML struct {
	Tenant string     `yaml:"tenant"`
	Roles  []roleYAML `yaml:"roles"`
}

type roleYAML struct {
	Name        string        `yaml:"role"`
	Permissions rolePermsYAML `yaml:"permissions"`
}

type rolePermsYAML struct {
	Models     listRuleYAML  `yaml:"models"`
	Tools      listRuleYAML  `yaml:"tools"`
	DataScopes listRuleYAML  `yaml:"data_scopes"`
	Topics     topicRuleYAML `yaml:"topics"`
	Budgets    budgetsYAML   `yaml:"budgets"`
	PIIPolicy  string        `yaml:"pii_policy"`
	Mode       string        `yaml:"mode"`
}

type listRuleYAML struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type topicRuleYAML struct {
	Deny []string `yaml:"deny"`
}

type budgetsYAML struct {
	TokensPerDay      int `yaml:"tokens_per_day"`
	RequestsPerMinute int `yaml:"requests_per_minute"`
}

// RenderRolesYAML produces a roles YAML document matching policy.LoadRoleSet format.
func (b *ConfigBuilder) RenderRolesYAML() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	rs := rolesYAML{Tenant: b.tenant}
	for _, r := range b.Roles {
		pii := r.PIIPolicy
		if pii == "" {
			pii = "block"
		}
		ry := roleYAML{
			Name: r.Name,
			Permissions: rolePermsYAML{
				Models: listRuleYAML{
					Allow: []string{"gpt-4o-mini"},
					Deny:  []string{},
				},
				Tools: listRuleYAML{
					Allow: orEmpty(r.ToolsAllow),
					Deny:  orEmpty(r.ToolsDeny),
				},
				DataScopes: listRuleYAML{
					Allow: orEmpty(r.ScopesAllow),
					Deny:  orEmpty(r.ScopesDeny),
				},
				Topics: topicRuleYAML{
					Deny: orEmpty(r.TopicsDeny),
				},
				Budgets: budgetsYAML{
					TokensPerDay:      r.TokensPerDay,
					RequestsPerMinute: r.RequestsPerMin,
				},
				PIIPolicy: pii,
				Mode:      "block",
			},
		}
		rs.Roles = append(rs.Roles, ry)
	}
	return yaml.Marshal(rs)
}

// RenderTenantYAML produces a tenant YAML document.
func (b *ConfigBuilder) RenderTenantYAML() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	type tenantAPIKey struct {
		ID         string            `yaml:"id"`
		HashSHA256 string            `yaml:"hash_sha256"`
		Sub        string            `yaml:"sub"`
		Roles      []string          `yaml:"roles"`
		Attributes map[string]string `yaml:"attributes"`
	}
	type tenantApp struct {
		ID        string `yaml:"id"`
		Mode      string `yaml:"mode"`
		PIIPolicy string `yaml:"pii_policy"`
	}
	type tenantYAML struct {
		ID             string         `yaml:"id"`
		Issuers        []string       `yaml:"issuers"`
		Audience       string         `yaml:"audience"`
		RoleAllowlist  []string       `yaml:"role_allowlist"`
		MaxJWTLifetime string         `yaml:"max_jwt_lifetime"`
		MaxClockSkew   string         `yaml:"max_clock_skew"`
		AllowedAlgs    []string       `yaml:"allowed_algs"`
		RequireJTI     bool           `yaml:"require_jti"`
		JWKSURLs       []string       `yaml:"jwks_urls"`
		JWKSPins       []any          `yaml:"jwks_pins"`
		Apps           []tenantApp    `yaml:"apps"`
		APIKeys        []tenantAPIKey `yaml:"api_keys"`
		HeaderMode     any            `yaml:"header_mode"`
	}

	issuers := b.Identity.Issuers
	if len(issuers) == 0 {
		issuers = []string{"https://accounts.example.com"}
	}
	jwksURLs := b.Identity.JWKSURLs
	if len(jwksURLs) == 0 {
		jwksURLs = make([]string, len(issuers))
		for i, iss := range issuers {
			jwksURLs[i] = iss + "/.well-known/jwks.json"
		}
	}

	roleNames := make([]string, 0, len(b.Roles))
	for _, r := range b.Roles {
		roleNames = append(roleNames, r.Name)
	}

	apiKeys := make([]tenantAPIKey, 0, len(b.APIKeys))
	for _, k := range b.APIKeys {
		// The setup wizard collects API key IDs but never handles the raw secret
		// material, so a real SHA-256 hash cannot be computed here.  Emit a
		// clearly-marked placeholder that operators must replace before the
		// rendered YAML can pass tenant.Validate().  The placeholder is
		// intentionally not 64 hex chars so it cannot be mistaken for a real hash.
		apiKeys = append(apiKeys, tenantAPIKey{
			ID:         k.ID,
			HashSHA256: "<replace-with-sha256-hex-of-api-key-" + k.ID + ">",
			Sub:        k.Sub,
			Roles:      k.Roles,
			Attributes: map[string]string{},
		})
	}

	t := tenantYAML{
		ID:             b.tenant,
		Issuers:        issuers,
		Audience:       "aifw://" + b.tenant,
		RoleAllowlist:  roleNames,
		MaxJWTLifetime: "1h",
		MaxClockSkew:   "30s",
		AllowedAlgs:    []string{"RS256", "ES256"},
		RequireJTI:     false,
		JWKSURLs:       jwksURLs,
		JWKSPins:       []any{},
		Apps:           []tenantApp{{ID: "default", Mode: "block", PIIPolicy: "block"}},
		APIKeys:        apiKeys,
		HeaderMode: map[string]any{
			"enabled":          false,
			"peer_spki_sha256": "",
		},
	}
	return yaml.Marshal(t)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
