package sharedstore

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

func TestPubSub_BroadcastsToAllSubscribers(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore(MemoryOptions{SubBufSize: 16})
	defer s.Close()
	var subs []Subscription
	const N = 16
	for i := 0; i < N; i++ {
		sub, err := s.Subscribe(ctx, "c")
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, sub)
	}
	var wg sync.WaitGroup
	wg.Add(N)
	got := make([]int, N)
	for i, sub := range subs {
		go func(i int, sub Subscription) {
			defer wg.Done()
			for range sub.Messages() {
				got[i]++
				if got[i] == 5 {
					return
				}
			}
		}(i, sub)
	}
	for i := 0; i < 5; i++ {
		if err := s.Publish(ctx, "c", []byte("hi")); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	for i, v := range got {
		if v != 5 {
			t.Errorf("sub %d got %d", i, v)
		}
	}
	for _, sub := range subs {
		_ = sub.Close()
	}
}

func TestPubSub_DropNewestOnSlowSubscriber(t *testing.T) {
	ctx := context.Background()
	const N = 1000
	const bufSize = 16
	s := NewMemoryStore(MemoryOptions{SubBufSize: bufSize})
	defer s.Close()
	slow, _ := s.Subscribe(ctx, "c")
	fast, _ := s.Subscribe(ctx, "c")

	// Fast reader drains in a goroutine, counting every delivered msg.
	fastCount := 0
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		for range fast.Messages() {
			fastCount++
		}
	}()

	// Slow never reads — drop-newest should take effect once its buffer
	// of size bufSize fills. Publish is paced so the fast goroutine can
	// keep up.
	for i := 0; i < N; i++ {
		if err := s.Publish(ctx, "c", []byte("x")); err != nil {
			t.Fatal(err)
		}
		// Small yield so fast's goroutine has a chance to drain.
		if i%16 == 0 {
			time.Sleep(100 * time.Microsecond)
		}
	}
	// Let fast finish draining, then close it.
	time.Sleep(50 * time.Millisecond)
	_ = fast.Close()
	<-fastDone
	// Fast should have received nearly all N (small tolerance for any
	// pre-drain drop). We assert fast lost few, while slow lost many.
	if fastCount < N-bufSize {
		t.Errorf("fast: want ~%d, got %d", N, fastCount)
	}

	_ = slow.Close()
	drained := 0
	for range slow.Messages() {
		drained++
	}
	if drained > bufSize {
		t.Errorf("slow should have ≤ %d, got %d", bufSize, drained)
	}
	if drained >= N {
		t.Errorf("slow should have dropped some; got all %d", drained)
	}
}

func TestPubSub_CloseUnsubscribes(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore(MemoryOptions{})
	defer s.Close()
	sub, _ := s.Subscribe(ctx, "c")
	_ = sub.Close()
	// Publishing after close should not panic and should deliver to no one.
	if err := s.Publish(ctx, "c", []byte("x")); err != nil {
		t.Fatal(err)
	}
	// The channel should be closed.
	select {
	case _, ok := <-sub.Messages():
		if ok {
			t.Error("expected closed channel")
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("timeout on closed channel drain")
	}
}

func TestPubSub_RateLimitedWarnLog(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	var bufMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &bufMu}, nil))
	s := NewMemoryStore(MemoryOptions{SubBufSize: 1, Logger: logger})
	defer s.Close()
	_, _ = s.Subscribe(ctx, "c")
	for i := 0; i < 100; i++ {
		_ = s.Publish(ctx, "c", []byte("x"))
	}
	// Expect at least one drop-newest warning but far fewer than 100.
	bufMu.Lock()
	n := bytes.Count(buf.Bytes(), []byte("drop-newest"))
	bufMu.Unlock()
	if n == 0 {
		t.Error("expected warn log")
	}
	if n > 5 {
		t.Errorf("expected rate-limited warn, got %d", n)
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
