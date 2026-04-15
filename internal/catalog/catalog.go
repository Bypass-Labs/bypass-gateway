package catalog

import "time"

// Catalog is the immutable, validated snapshot of a tenant's declared
// capabilities. It is safe for concurrent reads after Load returns.
type Catalog struct {
	VersionInt int       `yaml:"catalog_version"`
	Tenant     string    `yaml:"tenant"`
	UpdatedAt  time.Time `yaml:"updated_at"`
	UpdatedBy  string    `yaml:"updated_by"`

	Models        []Model             `yaml:"models"`
	Tools         []Tool              `yaml:"tools"`
	DataScopes    []DataScope         `yaml:"data_scopes"`
	Topics        []Topic             `yaml:"topics"`
	IdentityAttrs []IdentityAttribute `yaml:"identity_attributes"`

	// Built once in Load after validation; never mutated afterwards.
	toolByName map[string]*Tool
	scopeByPat map[string]*DataScope
	topicByID  map[string]*Topic
	modelByID  map[string]*Model
	attrByKey  map[string]*IdentityAttribute

	version  string // hex short (first 16 chars of sha256 of canonical YAML)
	hashFull [32]byte
}

// Version returns the sha256-short (16 hex chars) content hash of the
// canonical YAML representation of this catalog.
func (c *Catalog) Version() string { return c.version }

// HashFull returns the full 32-byte sha256 of the canonical YAML.
func (c *Catalog) HashFull() [32]byte { return c.hashFull }

// Model is a registered LLM backend.
type Model struct {
	ID       string   `yaml:"id"`
	Provider string   `yaml:"provider"`
	Tier     string   `yaml:"tier"`
	Tags     []string `yaml:"tags"`
}

// Tool is a registered capability the LLM may request.
type Tool struct {
	Name          string         `yaml:"name"`
	Description   string         `yaml:"description"`
	Source        string         `yaml:"source"`
	Arguments     []ToolArgument `yaml:"arguments"`
	SideEffect    SideEffect     `yaml:"side_effect"`
	Risk          Risk           `yaml:"risk"`
	TouchesScopes []string       `yaml:"touches_scopes"`
	PIIExposure   PIIExposure    `yaml:"pii_exposure"`
	Tags          []string       `yaml:"tags"`
	Notes         string         `yaml:"notes"`
}

// ToolArgument describes a declared tool argument.
type ToolArgument struct {
	Name     string   `yaml:"name"`
	Type     ArgType  `yaml:"type"`
	Required bool     `yaml:"required"`
	Values   []string `yaml:"values"`
}

// DataScope is a pattern that identifies a class of protected resources.
type DataScope struct {
	Pattern        string         `yaml:"pattern"`
	Classification Classification `yaml:"classification"`
	DerivedFrom    string         `yaml:"derived_from"`
	PII            bool           `yaml:"pii"`
	SOXControlled  bool           `yaml:"sox_controlled"`
}

// Topic is a semantic content topic produced by Slice 3 detection.
type Topic struct {
	ID            string   `yaml:"id"`
	Description   string   `yaml:"description"`
	RelatedScopes []string `yaml:"related_scopes"`
}

// IdentityAttribute declares a per-identity attribute usable in ABAC
// predicates and scope interpolations.
type IdentityAttribute struct {
	Key     string   `yaml:"key"`
	Type    AttrType `yaml:"type"`
	Values  []string `yaml:"values"`
	Ordered bool     `yaml:"ordered"`
}
