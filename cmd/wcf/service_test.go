package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWritePrivateAtomicCreatesAndReplacesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-definition")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(path, []byte("new")); err != nil {
		t.Fatalf("writePrivateAtomic: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "new" {
		t.Fatalf("content = %q, want new", raw)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %#o, want 0600", got)
	}
}

func TestEnvFlag(t *testing.T) {
	if got := envFlag(true); got != "1" {
		t.Fatalf("envFlag(true) = %q", got)
	}
	if got := envFlag(false); got != "0" {
		t.Fatalf("envFlag(false) = %q", got)
	}
}
