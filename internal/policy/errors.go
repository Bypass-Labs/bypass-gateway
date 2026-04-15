package policy

import "errors"

// Sentinel errors. All load-time failures wrap ErrInvalidRole and one of the
// more specific sentinels, so callers can match broadly or narrowly via
// errors.Is.
var (
	ErrInvalidRole             = errors.New("policy: invalid role")
	ErrDuplicateRole           = errors.New("policy: duplicate role")
	ErrInheritanceCycle        = errors.New("policy: inheritance cycle")
	ErrInheritanceMissing      = errors.New("policy: inheritance missing target")
	ErrInheritanceTooDeep      = errors.New("policy: inheritance depth > 16")
	ErrToolGrantWildcard       = errors.New("policy: wildcard not allowed in tool grant")
	ErrToolNotInCatalog        = errors.New("policy: tool.allow refers to unknown catalog tool")
	ErrScopeNotInCatalog       = errors.New("policy: scope pattern not in catalog")
	ErrInvalidPattern          = errors.New("policy: invalid scope pattern")
	ErrABACParse               = errors.New("policy: ABAC parse error")
	ErrABACTooDeep             = errors.New("policy: ABAC depth > 16")
	ErrABACUnknownAttribute    = errors.New("policy: ABAC unknown attribute")
	ErrABACUnorderedComparison = errors.New("policy: ABAC ordered op on unordered attr")
	ErrInvalidResource         = errors.New("policy: invalid resource string")
	ErrCatalogMismatch         = errors.New("policy: catalog hash mismatch")
	ErrInvalidArgument         = errors.New("policy: invalid argument")
	ErrPinMissing              = errors.New("policy: session pin required")
	ErrUnknownField            = errors.New("policy: unknown field")
)
