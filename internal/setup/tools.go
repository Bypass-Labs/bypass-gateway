package setup

// SetupTool describes a tool the setup AI consultant can invoke.
type SetupTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// SetupTools returns the 8 tools available during AI-guided setup.
func SetupTools() []SetupTool {
	return []SetupTool{
		{
			Name:        "add_tool",
			Description: "Register a new tool (capability) that the AI gateway will govern.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":           map[string]any{"type": "string", "description": "Unique tool name"},
					"description":    map[string]any{"type": "string", "description": "What the tool does"},
					"side_effect":    map[string]any{"type": "string", "enum": []string{"read", "write", "external", "dangerous"}},
					"risk":           map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
					"touches_scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"name", "description", "side_effect", "risk"},
			},
		},
		{
			Name:        "add_scope",
			Description: "Define a data scope pattern that classifies a category of protected resources.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":        map[string]any{"type": "string", "description": "Scope pattern (colon-separated segments)"},
					"classification": map[string]any{"type": "string", "enum": []string{"public", "internal", "confidential", "restricted"}},
					"pii":            map[string]any{"type": "boolean", "description": "Whether this scope contains PII"},
				},
				"required": []string{"pattern", "classification"},
			},
		},
		{
			Name:        "add_role",
			Description: "Create a new role with tool, scope, and topic permissions plus budget limits.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":             map[string]any{"type": "string", "description": "Unique role name"},
					"tools_allow":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"tools_deny":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"scopes_allow":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"scopes_deny":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"topics_deny":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"tokens_per_day":   map[string]any{"type": "integer", "description": "Daily token budget"},
					"requests_per_min": map[string]any{"type": "integer", "description": "Per-minute request limit"},
					"pii_policy":       map[string]any{"type": "string", "enum": []string{"block", "redact", "log"}},
				},
				"required": []string{"name"},
			},
		},
		{
			Name:        "add_topic",
			Description: "Define a topic that can be denied in role permissions.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "description": "Unique topic identifier"},
					"description": map[string]any{"type": "string", "description": "What this topic covers"},
				},
				"required": []string{"id", "description"},
			},
		},
		{
			Name:        "set_identity",
			Description: "Configure the identity/authentication method for the tenant.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"method":    map[string]any{"type": "string", "description": "Authentication method (e.g. jwt, api_key)"},
					"issuers":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"audience":  map[string]any{"type": "string"},
					"jwks_urls": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"method"},
			},
		},
		{
			Name:        "add_api_key",
			Description: "Register an API key for service-to-service authentication.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":    map[string]any{"type": "string", "description": "Unique key identifier"},
					"sub":   map[string]any{"type": "string", "description": "Subject (service identity)"},
					"roles": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"id", "sub", "roles"},
			},
		},
		{
			Name:        "get_current_config",
			Description: "Return the current configuration state as a JSON snapshot.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "validate_config",
			Description: "Run validation checks on the current configuration and return any errors.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}
