package main

import (
	"testing"
	"time"
)

// TestGoSafe_RecoversPanic proves a panic in a background goroutine is
// contained by goSafe instead of crashing the whole process — which would
// orphan the system proxy and cut all internet on the machine.
func TestGoSafe_RecoversPanic(t *testing.T) {
	ran := make(chan struct{})
	goSafe("test_panic", func() {
		defer close(ran)
		panic("boom")
	})

	select {
	case <-ran:
		// The task ran and panicked; reaching here (process still alive) means
		// goSafe's recover swallowed the panic. A bare `go func` would have
		// taken the whole test binary down instead.
	case <-time.After(2 * time.Second):
		t.Fatal("goSafe task never ran")
	}

	// A subsequent task still schedules and runs normally after a prior panic.
	ok := make(chan struct{})
	goSafe("test_ok", func() { close(ok) })
	select {
	case <-ok:
	case <-time.After(2 * time.Second):
		t.Fatal("goSafe did not run a second task after a recovered panic")
	}
}
