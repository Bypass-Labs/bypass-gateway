package scopetoken

import (
	"context"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
)

// MailboxKey returns the canonical (tenant, requestID, toolCallID) key.
func MailboxKey(tenant, requestID, toolCallID string) string {
	return "stk:mb:" + tenant + ":" + requestID + ":" + toolCallID
}

// Stage stores the JWS in the sharedstore mailbox under key with TTL.
// The actual proxy → tool dispatch (which fetches the mailbox entry) is
// out of scope for Slice 4.
func Stage(ctx context.Context, store sharedstore.Store, key, jws string, ttl time.Duration) error {
	return store.Set(ctx, key, []byte(jws), ttl)
}

// Fetch retrieves a mailbox entry. Used only by tests in Slice 4.
func Fetch(ctx context.Context, store sharedstore.Store, key string) ([]byte, error) {
	return store.Get(ctx, key)
}
