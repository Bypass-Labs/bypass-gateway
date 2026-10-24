package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

// Exercise the same enrollment commit as --enroll-only and reload it in a new
// OS process. Temporary HOME/APPDATA isolate this test from installed clients.
func TestEnrollmentSurvivesProcessRestart(t *testing.T) {
	if os.Getenv("BYPASS_TEST_ENROLLMENT_RESTART") == "1" {
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		s := cfg.Snapshot()
		if !cfg.Enrolled() || !cfg.Authenticated() || s.Mode != "org" || s.DeviceID != os.Getenv("BYPASS_TEST_DEVICE_ID") || s.TenantID != "tenant-a" || s.RefreshToken != "fixture-refresh" {
			t.Fatal("enrollment did not survive process restart")
		}
		return
	}
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("APPDATA", root)
	t.Setenv("USERPROFILE", root)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/enroll" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(enrollResponse{OK: true, ProjectID: "tenant-a", AuthToken: "fixture-access", RefreshToken: "fixture-refresh", SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test"})
	}))
	defer server.Close()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollClientOnce(cfg, server.URL, "fixture-app"); err != nil {
		t.Fatal(err)
	}
	id := cfg.Snapshot().DeviceID
	// Saving over an existing configuration matters on Windows.
	if err := enrollClientOnce(cfg, server.URL, "fixture-app"); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestEnrollmentSurvivesProcessRestart$", "-test.timeout=30s")
	child.Env = append(os.Environ(), "BYPASS_TEST_ENROLLMENT_RESTART=1", "BYPASS_TEST_DEVICE_ID="+id)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("restart: %v\n%s", err, output)
	}
}
