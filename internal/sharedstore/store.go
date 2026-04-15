// Package sharedstore defines the interface used by the firewall for any
// state that must be shared across proxy instances (rate limits, jti replay
// cache, pub/sub for policy/role deltas). Slice 1 ships an in-memory
// implementation; slice 2 adds a Redis backend with identical semantics.
package sharedstore

import (
	"context"
	"errors"
	"time"
)

// Store is the shared-state abstraction.
type Store interface {
	// Counter.
	Incr(ctx context.Context, key string) (int64, error)
	IncrBy(ctx context.Context, key string, n int64) (int64, error)
	GetCounter(ctx context.Context, key string) (int64, error)
	Expire(ctx context.Context, key string, ttl time.Duration) error
	SlidingWindowIncr(ctx context.Context, key string, window time.Duration) (int64, error)

	// Atomic create for jti — returns (created, err). created=false means key exists.
	SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)

	// Set.
	SAdd(ctx context.Context, key string, member string, ttl time.Duration) (bool, error)
	SRem(ctx context.Context, key string, member string) error
	SIsMember(ctx context.Context, key string, member string) (bool, error)

	// KV.
	Get(ctx context.Context, key string) ([]byte, error) // ErrNotFound on miss
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Del(ctx context.Context, key string) error

	// Pub/sub.
	Publish(ctx context.Context, channel string, payload []byte) error
	Subscribe(ctx context.Context, channel string) (Subscription, error)

	Close() error
}

// Subscription is a consumer-side handle for pub/sub.
type Subscription interface {
	Messages() <-chan Message
	Close() error
}

// Message is a pub/sub payload delivery.
type Message struct {
	Channel string
	Payload []byte
}

// Sentinel errors.
var (
	ErrNotFound = errors.New("sharedstore: not found")
	ErrClosed   = errors.New("sharedstore: closed")
)
