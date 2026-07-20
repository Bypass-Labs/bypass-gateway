package policy

import (
	"github.com/aifw/aifw/internal/policy/abac"
	"github.com/aifw/aifw/internal/tenant"
)

// Role is the raw YAML + compiled form of a policy role. Compiled fields
// are populated at New and never mutated afterwards.
type Role struct {
	Name string `yaml:"role"`
	// DisplayName is the human-facing label. Name is the immutable identity key
	// (devices, rule conditions.roles, and the bundle reference it); DisplayName
	// can be edited freely without breaking those references. Empty → callers
	// fall back to a prettified Name.
	DisplayName string      `yaml:"display_name,omitempty"`
	Extends     []string    `yaml:"extends"`
	Sensitive   bool        `yaml:"sensitive"`
	When        string      `yaml:"when"`
	Perms       Permissions `yaml:"permissions"`

	// Compiled once; read-only thereafter. Populated by Engine.New.
	whenPred    *abac.Node
	modelAllow  map[string]struct{}
	modelDeny   map[string]struct{}
	toolAllow   map[string]struct{}
	toolDeny    map[string]struct{}
	derivedDeny map[string]struct{}
	topicDeny   map[string]struct{}
	scopeAllow  []*ScopePattern
	scopeDeny   []*ScopePattern
	// scopeAllowGroups is set ONLY on synthetic multi-role composites. Each
	// group is one active role's scopeAllow list. A resource is allowed only
	// if it matches at least one pattern in EVERY group (AND across roles, OR
	// within a role) — the documented most-restrictive / intersect-allows
	// rule. nil for single (non-composite) roles, which use scopeAllow.
	scopeAllowGroups [][]*ScopePattern
	effectiveMode    tenant.Mode
	effectivePII     tenant.PIIPolicy
	budgets          Budgets
}

// Permissions is the YAML permissions stanza.
type Permissions struct {
	Models     ListRule         `yaml:"models"`
	Tools      ListRule         `yaml:"tools"`
	DataScopes ScopeRule        `yaml:"data_scopes"`
	Topics     TopicRule        `yaml:"topics"`
	Budgets    Budgets          `yaml:"budgets"`
	PIIPolicy  tenant.PIIPolicy `yaml:"pii_policy"`
	Mode       tenant.Mode      `yaml:"mode"`
	// ExcludedRules and ExcludedCategories carve managed detection rules out of
	// this policy's applicable set: an excluded rule ID or category (e.g. "RP")
	// is published to the assigned role's client bundle as disabled. Custom rules
	// are scoped via their own conditions.roles and are unaffected. Fail-closed
	// only seeds the managed rule's default action; administrators retain control.
	ExcludedRules      []string `yaml:"excluded_rules,omitempty"`
	ExcludedCategories []string `yaml:"excluded_categories,omitempty"`
}

// ListRule carries allow/deny name lists.
type ListRule struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// ScopeRule carries allow/deny scope-pattern lists.
type ScopeRule struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// TopicRule carries a deny list for topic labels.
type TopicRule struct {
	Deny []string `yaml:"deny"`
}

const (
	// MaxTokensPerDay and MaxRequestsPerMinute bound signed policy input to
	// values every enforcement client can represent and safely account for.
	MaxTokensPerDay      = 1_000_000_000
	MaxRequestsPerMinute = 10_000_000
)

// Budgets carries token and request limits to traffic enforcement layers. The
// policy evaluator stamps the effective values for an enforcing proxy to
// apply at admission and reconcile when provider usage is available.
type Budgets struct {
	TokensPerDay      int `yaml:"tokens_per_day"`
	RequestsPerMinute int `yaml:"requests_per_minute"`
}
