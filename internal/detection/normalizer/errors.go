package normalizer

import "errors"

// Sentinel errors. All errors returned by Normalize wrap one of these so
// callers can errors.Is them.
var (
	ErrInputTooLarge = errors.New("normalizer: input exceeds 64 KiB size cap")
	ErrInvalidUTF8   = errors.New("normalizer: input is not valid UTF-8")
	ErrDecodeBomb    = errors.New("normalizer: decode pass depth or byte cap exceeded")
)
