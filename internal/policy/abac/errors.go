package abac

import "errors"

var (
	ErrParse               = errors.New("abac: parse error")
	ErrTooDeep             = errors.New("abac: depth > 16")
	ErrUnknownAttribute    = errors.New("abac: unknown attribute")
	ErrUnorderedComparison = errors.New("abac: ordered op on unordered attr")
)
