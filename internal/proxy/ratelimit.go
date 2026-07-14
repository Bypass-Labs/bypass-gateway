package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// hmacSub returns hex(HMAC-SHA256(salt, sub))[:16]. Rate-limit and
// reputation buckets ALWAYS key on this, never on the raw sub.
func hmacSub(salt []byte, sub string) string {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(sub))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// rateTake performs one SlidingWindowIncr and reports allow/deny.
type slidingWindowCounter interface {
	SlidingWindowIncr(context.Context, string, time.Duration) (int64, error)
}

func rateTake(ctx context.Context, store slidingWindowCounter, key string, window time.Duration, cap int64) (bool, int64, error) {
	got, err := store.SlidingWindowIncr(ctx, key, window)
	if err != nil {
		return false, 0, err
	}
	if got > cap {
		return false, 0, nil
	}
	remaining := cap - got
	if remaining < 0 {
		remaining = 0
	}
	return true, remaining, nil
}
