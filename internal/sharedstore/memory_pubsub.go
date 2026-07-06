package sharedstore

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

type memSub struct {
	store     *MemoryStore
	channel   string
	ch        chan Message
	dropped   atomic.Int64
	lastWarn  atomic.Int64 // unix nano of last slog.Warn for this subscriber
	closeOnce sync.Once
}

func (m *memSub) Messages() <-chan Message { return m.ch }

func (m *memSub) Close() error {
	m.store.psMu.Lock()
	if subs, ok := m.store.psSubs[m.channel]; ok {
		delete(subs, m)
		if len(subs) == 0 {
			delete(m.store.psSubs, m.channel)
		}
	}
	// Close the channel while still holding psMu so it cannot race a concurrent
	// Publish send (which also runs under psMu). Otherwise the send panics with
	// "send on closed channel" and crashes the process.
	m.closeOnce.Do(func() { close(m.ch) })
	m.store.psMu.Unlock()
	return nil
}

// Publish delivers the payload to every subscriber on the given channel
// using a non-blocking send. When a subscriber's channel is full the
// newest message is dropped; a rate-limited warning is logged to prevent
// log floods.
func (s *MemoryStore) Publish(ctx context.Context, channel string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkClosed(); err != nil {
		return err
	}
	// Hold psMu across the delivery loop. The sends are non-blocking (select
	// with a default), so the critical section is bounded, and holding the lock
	// makes each send mutually exclusive with Close's close(ch) — closing the
	// "send on closed channel" crash window without a per-subscriber mutex.
	s.psMu.Lock()
	defer s.psMu.Unlock()
	subs := s.psSubs[channel]
	if len(subs) == 0 {
		return nil
	}

	for sub := range subs {
		msg := Message{Channel: channel, Payload: append([]byte(nil), payload...)}
		select {
		case sub.ch <- msg:
		default:
			sub.dropped.Add(1)
			// Rate-limit: at most 1 warn per second per subscriber.
			now := time.Now().UnixNano()
			last := sub.lastWarn.Load()
			if now-last >= int64(time.Second) && sub.lastWarn.CompareAndSwap(last, now) {
				s.logger.Warn("sharedstore: pubsub drop-newest on slow subscriber",
					slog.String("channel", channel),
					slog.Int64("dropped", sub.dropped.Load()),
				)
			}
		}
	}
	return nil
}

// Subscribe returns a Subscription with a buffered channel of size SubBufSize.
func (s *MemoryStore) Subscribe(ctx context.Context, channel string) (Subscription, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	sub := &memSub{
		store:   s,
		channel: channel,
		ch:      make(chan Message, s.subBuf),
	}
	s.psMu.Lock()
	if !s.psOpen {
		s.psMu.Unlock()
		return nil, ErrClosed
	}
	subs, ok := s.psSubs[channel]
	if !ok {
		subs = make(map[*memSub]struct{})
		s.psSubs[channel] = subs
	}
	subs[sub] = struct{}{}
	s.psMu.Unlock()
	return sub, nil
}
