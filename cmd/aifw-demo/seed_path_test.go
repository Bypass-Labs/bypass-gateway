package main

import (
	"path/filepath"
	"testing"
)

func TestStagingPathUsesSelectedConfigsDirectory(t *testing.T) {
	t.Setenv("AIFW_DEMO_CONFIGS_DIR", filepath.Join("wrong", "environment", "directory"))
	configsDir := filepath.Join("selected", "presentation", "configs")

	got := stagingPath(configsDir, "customers.yaml")
	want := filepath.Join(configsDir, "staging", "customers.yaml")
	if got != want {
		t.Fatalf("stagingPath() = %q, want %q", got, want)
	}
}
