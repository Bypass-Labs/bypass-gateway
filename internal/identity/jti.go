package identity

import (
	"context"
	"fmt"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
)

// JTICache is a replay cache keyed on (tenantID, jti). It wraps any
// sharedstore.Store, so the in-memory impl is trivially swappable for
// Redis in slice 2 without touching the JWT resolver.
type JTICache struct {
	store sharedstore.Store
}

// NewJTICache constructs a JTICache backed by s.
func NewJTICache(s sharedstore.Store) *JTICache {
	return &JTICache{store: s}
}

// CheckAndRecord atomically records the presence of jti under the given
// tenant with the given TTL. If the jti is already present it returns
// ErrReplayDetected.
func (c *JTICache) CheckAndRecord(ctx context.Context, tenantID, jti string, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("%w: non-positive ttl", ErrInvalidToken)
	}
	key := "jti:" + tenantID + ":" + jti
	created, err := c.store.SetNX(ctx, key, []byte{1}, ttl)
	if err != nil {
		return fmt.Errorf("jti: setnx: %w", err)
	}
	if !created {
		return ErrReplayDetected
	}
	return nil
}
