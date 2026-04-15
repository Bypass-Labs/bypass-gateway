package detection

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// MaxToolResultBytes is the sanitizer's input size cap (32 KiB).
const MaxToolResultBytes = 32 * 1024

// Sanitizer wraps a Detector to re-run Tier-1 detection on tool results
// before they are fed back to the LLM (TRD §5.2 stage 2a, T14 defense).
type Sanitizer struct {
	d *Detector
}

// NewSanitizer returns a Sanitizer that delegates detection to d.
func NewSanitizer(d *Detector) *Sanitizer {
	return &Sanitizer{d: d}
}

// SanitizeInput carries the context the detector needs to score the
// tool result as if it were user input (same tenant, same role).
type SanitizeInput struct {
	Tenant         string
	RoleID         string
	PolicyVersion  string
	CatalogVersion string
	Sub            string
	SessionID      string
	ToolName       string
	Result         []byte
}

// SanitizeResult is the sanitizer's output. When Blocked is true the
// wrapped bytes MUST NOT be forwarded to the LLM.
type SanitizeResult struct {
	Wrapped    []byte
	Blocked    bool
	ReasonCode string
	Delimiter  string
	Matched    []string
}

// Sanitize runs the detector on raw and, if allowed, wraps the raw bytes
// with a per-request 128-bit random delimiter. If the delimiter appears
// inside raw (re-injection attempt), a fresh delimiter is regenerated up
// to a small bounded retry; if all retries collide, the result is blocked.
func (s *Sanitizer) Sanitize(ctx context.Context, in SanitizeInput) (*SanitizeResult, error) {
	if len(in.Result) > MaxToolResultBytes {
		return &SanitizeResult{
			Blocked:    true,
			ReasonCode: "detection_sanitizer_blocked",
		}, ErrSanitizeTooLarge
	}

	res, err := s.d.Detect(ctx, DetectInput{
		Tenant:         in.Tenant,
		RoleID:         in.RoleID,
		PolicyVersion:  in.PolicyVersion,
		CatalogVersion: in.CatalogVersion,
		Text:           string(in.Result),
		SessionID:      in.SessionID,
		Sub:            in.Sub,
	})
	if err != nil {
		return nil, fmt.Errorf("detection: sanitize detect: %w", err)
	}
	if res.Verdict == "block" {
		// Remap the reason so audit logs can distinguish user-side blocks
		// from tool-result blocks.
		reason := "detection_sanitizer_blocked"
		return &SanitizeResult{
			Blocked:    true,
			ReasonCode: reason,
			Matched:    res.MatchedRules,
		}, nil
	}

	delim, err := generateDelimiter(in.Result, 8)
	if err != nil {
		return nil, err
	}
	wrapped := make([]byte, 0, len(in.Result)+2*len(delim)+2)
	wrapped = append(wrapped, []byte(delim)...)
	wrapped = append(wrapped, '\n')
	wrapped = append(wrapped, in.Result...)
	wrapped = append(wrapped, '\n')
	wrapped = append(wrapped, []byte(delim)...)
	return &SanitizeResult{
		Wrapped:   wrapped,
		Delimiter: delim,
		Matched:   res.MatchedRules,
	}, nil
}

// generateDelimiter returns a per-request random delimiter that does
// not occur anywhere inside raw. 128 bits of entropy make collisions
// vanishingly unlikely; retries bound the worst case.
func generateDelimiter(raw []byte, maxRetries int) (string, error) {
	for i := 0; i < maxRetries; i++ {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("detection: sanitize rand: %w", err)
		}
		d := "<<TR-" + hex.EncodeToString(b[:]) + ">>"
		if !bytes.Contains(raw, []byte(d)) {
			return d, nil
		}
	}
	return "", fmt.Errorf("%w: delimiter collision after retries", ErrInvalidInput)
}
