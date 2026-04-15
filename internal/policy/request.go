package policy

import "github.com/aifw/aifw/internal/identity"

// Request is the request-phase input to Engine.Evaluate. The engine never
// mutates or retains pointers from a Request.
type Request struct {
	Identity       *identity.Identity
	RoleNames      []string // pre-intersected with tenant allowlist by caller
	Model          string
	Tools          []ToolRef
	Topics         []string // labels from Slice 3 (read-only input here)
	ScopeAccesses  []ScopeAccess
	PinnedVersions SessionPin
	ToolsRequired  bool
	RequirePin     bool // set by session-bound callers
}

// ToolRef names a tool the request wishes to expose.
type ToolRef struct{ Name string }

// ScopeAccess is a request-phase scope access item.
type ScopeAccess struct {
	Tool   string
	Scopes []string // pre-interpolated resource strings
}

// SessionPin is the catalog+policy version pair captured at session start.
type SessionPin struct {
	PolicyVersion  string
	CatalogVersion string
}

// IsZero reports whether the pin is unset.
func (p SessionPin) IsZero() bool {
	return p.PolicyVersion == "" && p.CatalogVersion == ""
}

// ToolCallRequest is the response-phase input to Engine.AuthorizeToolCall.
type ToolCallRequest struct {
	Identity  *identity.Identity
	RoleNames []string // pinned at session start
	Tool      string
	Resources []string // resource strings extracted from args
	Args      map[string]string
	Pinned    SessionPin
}
