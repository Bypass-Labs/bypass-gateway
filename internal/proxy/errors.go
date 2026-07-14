// Package proxy is the AI Firewall's OpenAI-compatible HTTP frontend.
// It runs the TRD §5.1 input pipeline + §5.2 output pipeline on every
// chat/completions request, mints scope tokens for authorized tool
// calls (staged in the sharedstore mailbox, never returned to clients),
// and exposes /healthz, /readyz, and per-tenant JWKS.
package proxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// ErrorEnvelope is the OpenAI-compatible error shape.
type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

// ErrorBody is the inner error block.
type ErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Param   any    `json:"param"`
	Code    string `json:"code"`
}

// proxyError is the constrained internal error class.
type proxyError struct {
	status     int
	envType    string
	code       string
	message    string
	retryAfter int
	cause      error
}

func (e *proxyError) Error() string {
	if e.cause != nil {
		return e.cause.Error()
	}
	return e.message
}

func (e *proxyError) Unwrap() error { return e.cause }

// Predefined constrained-enum errors. NEVER copy raw policy/detection
// reason codes into Message or Code.
func errAuthMissing() *proxyError {
	return &proxyError{
		status: 401, envType: "authentication_error", code: "missing_credentials",
		message: "Authentication required.",
	}
}
func errAuthInvalid(cause error) *proxyError {
	return &proxyError{
		status: 401, envType: "authentication_error", code: "invalid_credentials",
		message: "Authentication failed.", cause: cause,
	}
}
func errPolicyDenied() *proxyError {
	return &proxyError{
		status: 403, envType: "permission_error", code: "policy_denied",
		message: "Request denied by policy.",
	}
}
func errContentBlocked() *proxyError {
	return &proxyError{
		status: 403, envType: "permission_error", code: "content_blocked",
		message: "Request blocked by content policy.",
	}
}
func errToolCallDenied() *proxyError {
	return &proxyError{
		status: 403, envType: "permission_error", code: "tool_call_denied",
		message: "Tool call denied by policy.",
	}
}
func errRateLimited() *proxyError {
	return &proxyError{
		status: 429, envType: "rate_limit_error", code: "rate_limit_exceeded",
		message: "Rate limit exceeded.", retryAfter: 1,
	}
}
func errRequestBudgetExceeded() *proxyError {
	return &proxyError{
		status: 429, envType: "rate_limit_error", code: "request_budget_exceeded",
		message: "Role request budget exceeded.", retryAfter: 60,
	}
}
func errTokenBudgetExceeded(now time.Time) *proxyError {
	return &proxyError{
		status: 429, envType: "rate_limit_error", code: "token_budget_exceeded",
		message: "Role token budget exceeded.", retryAfter: retryAfterUTCReset(now),
	}
}
func errTooLarge() *proxyError {
	return &proxyError{
		status: 413, envType: "invalid_request_error", code: "request_too_large",
		message: "Request body too large.",
	}
}
func errTooManyMessages() *proxyError {
	return &proxyError{
		status: 413, envType: "invalid_request_error", code: "too_many_messages",
		message: "Too many messages in request.",
	}
}
func errInvalidRequest(cause error) *proxyError {
	return &proxyError{
		status: 400, envType: "invalid_request_error", code: "invalid_request",
		message: "Invalid request.", cause: cause,
	}
}
func errUpstream(cause error) *proxyError {
	return &proxyError{
		status: 502, envType: "api_error", code: "upstream_error",
		message: "Upstream model unavailable.", cause: cause,
	}
}
func errUpstreamTimeout(cause error) *proxyError {
	return &proxyError{
		status: 504, envType: "api_error", code: "upstream_timeout",
		message: "Upstream model timed out.", cause: cause,
	}
}
func errStreamAborted(cause error) *proxyError {
	return &proxyError{
		status: 502, envType: "api_error", code: "stream_aborted",
		message: "Streaming response aborted.", cause: cause,
	}
}
func errInternal(cause error) *proxyError {
	return &proxyError{
		status: 500, envType: "api_error", code: "internal_error",
		message: "Internal error.", cause: cause,
	}
}
func errUpstreamUnavailable() *proxyError {
	return &proxyError{
		status: 503, envType: "api_error", code: "upstream_error",
		message: "Upstream model unavailable.",
	}
}

// writeError writes an ErrorEnvelope. Always sets Content-Type, no-store,
// and nosniff.
func writeError(w http.ResponseWriter, e *proxyError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var maxBytesErr *http.MaxBytesError
	if errors.As(e.cause, &maxBytesErr) {
		e = errTooLarge()
	}
	if e.retryAfter > 0 {
		w.Header().Set("Retry-After", retryAfterValue(e.retryAfter))
	}
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(ErrorEnvelope{Error: ErrorBody{
		Message: e.message, Type: e.envType, Code: e.code,
	}})
}
