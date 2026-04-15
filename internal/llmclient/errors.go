// Package llmclient is the AI Firewall's shared OpenAI-compatible HTTP
// client for upstream LLM providers. It is used by the proxy package and
// by any future component that needs to talk to a chat/completions or
// embeddings endpoint with the firewall's SSRF guard, redirect refusal,
// and narrow retry policy applied.
package llmclient

import "errors"

// Sentinel errors returned by Client. All are errors.Is-comparable.
var (
	ErrUpstreamUnavailable     = errors.New("llmclient: upstream unavailable")
	ErrUpstreamRateLimited     = errors.New("llmclient: upstream rate limited")
	ErrUpstreamInvalidResponse = errors.New("llmclient: upstream invalid response")
	ErrSSRFBlocked             = errors.New("llmclient: ssrf blocked")
	ErrContextCanceled         = errors.New("llmclient: context canceled")
	ErrConfig                  = errors.New("llmclient: config")
	ErrStreamIdleTimeout       = errors.New("llmclient: stream idle timeout")
	ErrStreamWallClock         = errors.New("llmclient: stream wallclock exceeded")
	ErrStreamSizeCap           = errors.New("llmclient: stream size cap exceeded")
)

// APIError wraps a non-2xx upstream response. The body is bounded at 4 KiB.
type APIError struct {
	Status int
	Body   []byte
	Err    error
}

func (e *APIError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return "llmclient: api error"
}

func (e *APIError) Unwrap() error { return e.Err }
