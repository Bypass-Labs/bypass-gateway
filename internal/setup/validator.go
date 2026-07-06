package setup

import "fmt"

// ValidationError describes a single configuration problem.
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Validate checks the builder state for completeness and cross-reference
// integrity. It returns nil when the configuration is valid.
func (b *ConfigBuilder) Validate() []ValidationError {
	b.mu.Lock()
	defer b.mu.Unlock()

	var errs []ValidationError

	if len(b.Tools) == 0 {
		errs = append(errs, ValidationError{Field: "tools", Message: "at least one tool must be defined"})
	}
	if len(b.Roles) == 0 {
		errs = append(errs, ValidationError{Field: "roles", Message: "at least one role must be defined"})
	}
	if b.Identity.Method == "" {
		errs = append(errs, ValidationError{Field: "identity", Message: "identity method must be set"})
	}

	// Build lookup sets for cross-reference checks.
	toolSet := make(map[string]struct{}, len(b.Tools))
	for _, t := range b.Tools {
		toolSet[t.Name] = struct{}{}
	}
	scopeSet := make(map[string]struct{}, len(b.Scopes))
	for _, s := range b.Scopes {
		scopeSet[s.Pattern] = struct{}{}
	}
	topicSet := make(map[string]struct{}, len(b.Topics))
	for _, t := range b.Topics {
		topicSet[t.ID] = struct{}{}
	}

	for _, r := range b.Roles {
		for _, t := range r.ToolsAllow {
			if _, ok := toolSet[t]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("roles[%s].tools_allow", r.Name),
					Message: fmt.Sprintf("tool %q not defined", t),
				})
			}
		}
		for _, t := range r.ToolsDeny {
			if _, ok := toolSet[t]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("roles[%s].tools_deny", r.Name),
					Message: fmt.Sprintf("tool %q not defined", t),
				})
			}
		}
		for _, s := range r.ScopesAllow {
			if _, ok := scopeSet[s]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("roles[%s].scopes_allow", r.Name),
					Message: fmt.Sprintf("scope %q not defined", s),
				})
			}
		}
		for _, s := range r.ScopesDeny {
			if _, ok := scopeSet[s]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("roles[%s].scopes_deny", r.Name),
					Message: fmt.Sprintf("scope %q not defined", s),
				})
			}
		}
		for _, t := range r.TopicsDeny {
			if _, ok := topicSet[t]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("roles[%s].topics_deny", r.Name),
					Message: fmt.Sprintf("topic %q not defined", t),
				})
			}
		}
	}

	// A tool that touches an undeclared scope passes here but fails catalog.Load
	// at apply/export time (ErrCatalogToolTouchesUnknown) — surface it now so
	// "valid" and "apply" agree instead of a later opaque 500.
	for _, t := range b.Tools {
		for _, s := range t.TouchesScopes {
			if _, ok := scopeSet[s]; !ok {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("tools[%s].touches_scopes", t.Name),
					Message: fmt.Sprintf("scope %q not defined", s),
				})
			}
		}
	}

	return errs
}
