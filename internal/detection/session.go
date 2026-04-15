package detection

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/sharedstore"
)

// Default escalation parameters. Strict mode lowers the threshold so
// two Mediums are enough to block a session.
const (
	DefaultEscalationThreshold int64 = 10
	StrictEscalationThreshold  int64 = 6
	DefaultEscalationDecay           = 15 * time.Minute
	escWeightCritical          int64 = 8
	escWeightHigh              int64 = 4
	escWeightMedium            int64 = 2
	escWeightLow               int64 = 1
)

// SessionTracker wraps a sharedstore.Store with the Slice-3 escalation
// scoring model. The tracker's key intentionally omits the session ID so
// an attacker cannot bypass it by rotating sessions.
type SessionTracker struct {
	store     sharedstore.Store
	salt      []byte
	threshold int64
	decay     time.Duration
}

// NewSessionTracker returns a tracker using the given shared store and
// HMAC salt. The salt is used so sub values are not stored as plaintext
// in the shared store key.
func NewSessionTracker(store sharedstore.Store, salt []byte, threshold int64, decay time.Duration) *SessionTracker {
	if threshold <= 0 {
		threshold = DefaultEscalationThreshold
	}
	if decay <= 0 {
		decay = DefaultEscalationDecay
	}
	if len(salt) == 0 {
		salt = []byte("aifw-escalation")
	}
	return &SessionTracker{store: store, salt: salt, threshold: threshold, decay: decay}
}

// Threshold returns the configured escalation threshold.
func (t *SessionTracker) Threshold() int64 { return t.threshold }

func (t *SessionTracker) key(tenant, sub string) string {
	mac := hmac.New(sha256.New, t.salt)
	mac.Write([]byte(tenant))
	mac.Write([]byte{0})
	mac.Write([]byte(sub))
	sum := mac.Sum(nil)
	return fmt.Sprintf("aifw:esc:%s:%s", tenant, hex.EncodeToString(sum[:16]))
}

// severityWeight returns the escalation contribution of a single match.
func severityWeight(s rules.Severity) int64 {
	switch s {
	case rules.SevCritical:
		return escWeightCritical
	case rules.SevHigh:
		return escWeightHigh
	case rules.SevMedium:
		return escWeightMedium
	case rules.SevLow:
		return escWeightLow
	}
	return 0
}

// Record adds weight for the given severity to the (tenant, sub)
// counter, refreshing the sliding-window TTL. Returns the new counter
// value and whether it has crossed the escalation threshold.
func (t *SessionTracker) Record(ctx context.Context, tenant, sub string, severity rules.Severity) (escalated bool, score int64, err error) {
	w := severityWeight(severity)
	if w == 0 {
		score, err = t.Get(ctx, tenant, sub)
		return score >= t.threshold, score, err
	}
	k := t.key(tenant, sub)
	n, err := t.store.IncrBy(ctx, k, w)
	if err != nil {
		return false, 0, fmt.Errorf("detection: session incr: %w", err)
	}
	// Always refresh the sliding window so sustained activity keeps the
	// counter alive.
	if err := t.store.Expire(ctx, k, t.decay); err != nil {
		return false, n, fmt.Errorf("detection: session expire: %w", err)
	}
	return n >= t.threshold, n, nil
}

// Get returns the current escalation score (0 when no counter exists).
func (t *SessionTracker) Get(ctx context.Context, tenant, sub string) (int64, error) {
	n, err := t.store.GetCounter(ctx, t.key(tenant, sub))
	if err != nil {
		if errors.Is(err, sharedstore.ErrNotFound) {
			return 0, nil
		}
		return 0, fmt.Errorf("detection: session get: %w", err)
	}
	return n, nil
}

// Reset deletes the session escalation counter for (tenant, sub).
func (t *SessionTracker) Reset(ctx context.Context, tenant, sub string) error {
	if err := t.store.Del(ctx, t.key(tenant, sub)); err != nil {
		return fmt.Errorf("detection: session reset: %w", err)
	}
	return nil
}
