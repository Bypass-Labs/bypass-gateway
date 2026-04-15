// Package detection is the Slice-3 orchestrator. It wires the normalizer,
// rule engine, scorer, verdict cache, and session escalation tracker into
// a single Detect() entry point consumed by the proxy.
package detection

import "errors"

// Typed error sentinels. Every exported error path returns one of these
// so callers can errors.Is them.
var (
	ErrDetectorClosed   = errors.New("detection: detector is closed")
	ErrSanitizeTooLarge = errors.New("detection: tool result exceeds size cap")
	ErrInvalidInput     = errors.New("detection: invalid input")
)
