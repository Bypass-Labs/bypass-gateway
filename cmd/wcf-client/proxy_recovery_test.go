package main

import (
	"errors"
	"testing"
)

func TestClearStaleSystemProxy(t *testing.T) {
	var cleared string
	err := clearStaleSystemProxy("localhost:8400",
		func(addr string) bool { return addr == "localhost:8400" },
		func(addr string) error {
			cleared = addr
			return nil
		},
	)
	if err != nil {
		t.Fatalf("clear stale proxy: %v", err)
	}
	if cleared != "localhost:8400" {
		t.Fatalf("cleared %q, want localhost:8400", cleared)
	}
}

func TestClearStaleSystemProxyNoopWhenNotSet(t *testing.T) {
	cleared := false
	err := clearStaleSystemProxy("localhost:8400",
		func(string) bool { return false },
		func(string) error {
			cleared = true
			return nil
		},
	)
	if err != nil {
		t.Fatalf("clear stale proxy: %v", err)
	}
	if cleared {
		t.Fatal("clear called when proxy was not set")
	}
}

func TestClearStaleSystemProxyReturnsClearError(t *testing.T) {
	wantErr := errors.New("boom")
	err := clearStaleSystemProxy("localhost:8400",
		func(string) bool { return true },
		func(string) error { return wantErr },
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped clear error, got %v", err)
	}
}
