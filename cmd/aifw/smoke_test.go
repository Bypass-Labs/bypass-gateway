package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// findRepoRoot walks upward until it finds go.mod.
func findRepoRoot(t *testing.T) string {
	t.Helper()
	d, _ := os.Getwd()
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		d = filepath.Dir(d)
	}
	t.Fatalf("could not find repo root")
	return ""
}

func TestCmd_Aifw_StartsAndShutsDown(t *testing.T) {
	t.Setenv("AIFW_DEV", "1")
	root := findRepoRoot(t)
	cfg, err := loadDaemonConfig(filepath.Join(root, "configs/examples/slice4-smoke.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// Make all paths absolute relative to repo root.
	cfg.TenantsDir = filepath.Join(root, cfg.TenantsDir)
	cfg.CatalogPath = filepath.Join(root, cfg.CatalogPath)
	cfg.RolesPath = filepath.Join(root, cfg.RolesPath)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv, cleanup, err := buildServer(context.Background(), cfg, logger)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer cleanup()
	go func() { _ = srv.Start() }()

	// Wait until listener is bound.
	deadline := time.Now().Add(2 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		if a := srv.Addr(); a != "" {
			addr = a
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server did not bind")
	}

	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("healthz status=%d", resp.StatusCode)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}
