package sharedstore

import (
	"context"
	"sync"
	"testing"
)

// TestPublishRacesClose reproduces the "send on closed channel" crash: Publish
// delivering to a subscriber while that subscriber (or the whole store) is
// closing. Before the fix this panics (and -race flags a data race) because
// Publish sent outside the lock that Close uses to close the channel.
func TestPublishRacesClose(t *testing.T) {
	for iter := 0; iter < 300; iter++ {
		s := NewMemoryStore(MemoryOptions{SubBufSize: 1})
		sub, err := s.Subscribe(context.Background(), "c")
		if err != nil {
			t.Fatalf("subscribe: %v", err)
		}
		// Drain so the buffer frees up and the non-blocking send path is exercised.
		go func() {
			for range sub.Messages() {
			}
		}()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = s.Publish(context.Background(), "c", []byte("x"))
			}
		}()
		go func() {
			defer wg.Done()
			_ = sub.Close() // races the publisher: must not panic
		}()
		wg.Wait()
		_ = s.Close()
	}
}

// TestPublishRacesStoreClose is the store-shutdown variant of the same race.
func TestPublishRacesStoreClose(t *testing.T) {
	for iter := 0; iter < 300; iter++ {
		s := NewMemoryStore(MemoryOptions{SubBufSize: 1})
		sub, err := s.Subscribe(context.Background(), "c")
		if err != nil {
			t.Fatalf("subscribe: %v", err)
		}
		go func() {
			for range sub.Messages() {
			}
		}()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = s.Publish(context.Background(), "c", []byte("x"))
			}
		}()
		go func() {
			defer wg.Done()
			_ = s.Close() // closes all subscriber channels while publish is in flight
		}()
		wg.Wait()
	}
}
