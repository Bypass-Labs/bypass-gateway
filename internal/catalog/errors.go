package catalog

import "errors"

// Sentinel errors. All load/validate errors wrap ErrInvalidCatalog AND one of
// the more-specific sentinels, so callers can match broad or narrow via
// errors.Is.
var (
	ErrInvalidCatalog            = errors.New("catalog: invalid")
	ErrUnknownField              = errors.New("catalog: unknown field")
	ErrInvalidEnum               = errors.New("catalog: invalid enum value")
	ErrDuplicateID               = errors.New("catalog: duplicate id")
	ErrUnknownAttribute          = errors.New("catalog: unknown identity attribute")
	ErrCatalogToolTouchesUnknown = errors.New("catalog: tool touches unknown scope")
	ErrInvalidScopePattern       = errors.New("catalog: invalid scope pattern syntax")
	ErrTopicRelatedUnknown       = errors.New("catalog: topic related_scope unknown")
)
