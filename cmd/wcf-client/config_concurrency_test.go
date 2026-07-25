package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestConfigConcurrentHandlersUpdatesAndSaves(t *testing.T) {
	cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
	cfg.ApplyDefaults()
	cfg.SetMode("org")
	cfg.SetEnrollment("https://tenant-0.example", "app-0")
	cfg.SetAuth("token-0", "refresh-0", "user-0@example.com")

	proxy := NewProxy(cfg, nil)
	dashboard := NewDashboard(cfg, proxy)

	const iterations = 100
	errCh := make(chan error, iterations*2)
	var wg sync.WaitGroup

	for writer := 0; writer < 2; writer++ {
		writer := writer
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 1; i <= iterations; i++ {
				epoch := writer*iterations + i
				cfg.SetEnrollment(
					fmt.Sprintf("https://tenant-%d.example", epoch),
					fmt.Sprintf("app-%d", epoch),
				)
				cfg.SetAuth(
					fmt.Sprintf("token-%d", epoch),
					fmt.Sprintf("refresh-%d", epoch),
					fmt.Sprintf("user-%d@example.com", epoch),
				)
				if err := cfg.Save(); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				snap := cfg.Snapshot()
				if epochSuffix(snap.TenantURL) != epochSuffix(snap.AppID) {
					errCh <- fmt.Errorf("mixed enrollment snapshot: tenant=%q app=%q", snap.TenantURL, snap.AppID)
					return
				}
				if epochSuffix(snap.AuthToken) != epochSuffix(snap.RefreshToken) ||
					epochSuffix(snap.AuthToken) != epochSuffix(snap.Email) {
					errCh <- fmt.Errorf("mixed auth snapshot: token=%q refresh=%q email=%q", snap.AuthToken, snap.RefreshToken, snap.Email)
					return
				}

				recorder := httptest.NewRecorder()
				dashboard.handleStatus(recorder, httptest.NewRequest("GET", "/api/status", nil))
				if recorder.Code != 200 {
					errCh <- fmt.Errorf("status handler returned %d", recorder.Code)
					return
				}
				var status statusResponse
				if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
					errCh <- fmt.Errorf("decode status: %w", err)
					return
				}
				if strings.Contains(recorder.Body.String(), `"app_id"`) || strings.Contains(recorder.Body.String(), `app-`) {
					errCh <- fmt.Errorf("status response exposed the enrollment App ID: %s", recorder.Body.String())
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	// A final save must leave a complete, valid file rather than a partial or
	// stale temporary file after the concurrent save pressure above.
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("saved config is invalid JSON: %v", err)
	}
	current := cfg.Snapshot()
	if persisted != current {
		t.Fatalf("saved snapshot does not match current config:\n persisted=%+v\n current=%+v", persisted, current)
	}
}

func epochSuffix(value string) int {
	value = strings.TrimSuffix(value, ".example")
	value = strings.TrimSuffix(value, "@example.com")
	idx := strings.LastIndexByte(value, '-')
	if idx < 0 {
		return -1
	}
	epoch, err := strconv.Atoi(value[idx+1:])
	if err != nil {
		return -1
	}
	return epoch
}

func TestManagedProvisioningDefaultsRequireCompleteEnrollmentTuple(t *testing.T) {
	tests := []struct {
		name      string
		tenantURL string
		appID     string
	}{
		{name: "tenant only", tenantURL: "https://managed.example"},
		{name: "app only", appID: "managed-app"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.ApplyManagedProvisioningDefaults(test.tenantURL, test.appID, true)
			snapshot := cfg.Snapshot()
			if snapshot.TenantURL != "" || snapshot.AppID != "" {
				t.Fatalf("partial managed enrollment tuple was applied: %+v", snapshot)
			}
			if !snapshot.UpdateCheckDisabled {
				t.Fatal("independent managed update opt-out was not applied")
			}
		})
	}
}

func TestManagedProvisioningDefaultsPreserveExplicitNonOrgMode(t *testing.T) {
	for _, mode := range []string{"guest", "selfserve"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &Config{Mode: mode}
			cfg.ApplyManagedProvisioningDefaults(
				"https://managed.example", "managed-app", true,
			)
			snapshot := cfg.Snapshot()
			if snapshot.Mode != mode || snapshot.TenantURL != "" || snapshot.AppID != "" {
				t.Fatalf("managed org defaults changed explicit %s intent: %+v", mode, snapshot)
			}
			if !snapshot.UpdateCheckDisabled {
				t.Fatal("independent managed update opt-out was not applied")
			}
		})
	}
}

// Keep direct access to Config's JSON fields inside config.go. The exported
// fields remain for backward-compatible JSON decoding and test literals, but
// runtime code must use a snapshot or a locked setter.
func TestProductionCodeDoesNotBypassConfigLock(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]bool{
		"Mode": true, "GatewayURL": true, "TenantURL": true, "TenantID": true, "AppID": true,
		"DeviceID":  true,
		"AuthToken": true, "RefreshToken": true, "Email": true,
		"DismissedVersion": true, "UpdateCheckDisabled": true,
		"ProxyAddr": true, "DashboardAddr": true,
	}

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") ||
			strings.HasSuffix(name, "_test.go") || name == "config.go" {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			sel, ok := node.(*ast.SelectorExpr)
			if !ok || !fields[sel.Sel.Name] || !looksLikeConfigExpr(sel.X) {
				return true
			}
			t.Errorf("%s bypasses Config locking with direct field access to %s", name, sel.Sel.Name)
			return true
		})
	}
}

func looksLikeConfigExpr(expr ast.Expr) bool {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name == "cfg" || value.Name == "config"
	case *ast.SelectorExpr:
		return value.Sel.Name == "cfg" || value.Sel.Name == "config"
	default:
		return false
	}
}
