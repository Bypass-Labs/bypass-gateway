//go:build integration

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func TestDeviceRoutingConfigPersistsAcrossGatewayInstances(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for device-routing integration tests")
	}
	firstDB, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = firstDB.Close() })
	secondDB, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secondDB.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, firstDB.db, nil); err != nil {
		t.Fatal(err)
	}
	tenantID := "routing-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if _, err := firstDB.db.ExecContext(cleanupCtx,
			`DELETE FROM demo.device_routing_configs WHERE tenant_id = $1`, tenantID); err != nil {
			t.Errorf("clean device routing config: %v", err)
		}
	})

	first := &demoServer{rt: &demoRuntime{demoDB: firstDB}}
	second := &demoServer{rt: &demoRuntime{demoDB: secondDB}}
	putDeviceConfig := func(t *testing.T, server *demoServer, body string) {
		t.Helper()
		rec := httptest.NewRecorder()
		server.handleAdminDeviceConfig(rec, httptest.NewRequest(http.MethodPut,
			"/api/admin/device-config?tenant_id="+tenantID, strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT device config status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	getDeviceConfig := func(t *testing.T, server *demoServer) deviceRoutingConfig {
		t.Helper()
		rec := httptest.NewRecorder()
		server.handleAdminDeviceConfig(rec, httptest.NewRequest(http.MethodGet,
			"/api/admin/device-config?tenant_id="+tenantID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET device config status=%d body=%s", rec.Code, rec.Body.String())
		}
		var response struct {
			TrafficModes      map[string]string             `json:"traffic_modes"`
			TrafficExclusions map[string][]trafficExclusion `json:"traffic_exclusions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return deviceRoutingConfig{
			TrafficModes: response.TrafficModes, TrafficExclusions: response.TrafficExclusions,
		}
	}

	// A dashboard mutation on one gateway must be the value used by a client
	// policy request scheduled on another gateway process.
	putDeviceConfig(t, first, `{"traffic_modes":{"windows":"all"}}`)
	if got := getDeviceConfig(t, second); got.TrafficModes["windows"] != "all" {
		t.Fatalf("replacement gateway read Windows mode %q, want all", got.TrafficModes["windows"])
	}

	// Partial updates from separate replicas merge atomically rather than
	// replacing the other OS or its exclusion list with defaults.
	updates := []func() error{
		func() error {
			_, err := first.rt.updateDeviceRoutingConfig(ctx, tenantID,
				map[string]string{"macos": "all_plus_exclusions"},
				map[string][]trafficExclusion{"macos": {{Type: "host", Value: "direct.example"}}})
			return err
		},
		func() error {
			_, err := second.rt.updateDeviceRoutingConfig(ctx, tenantID,
				map[string]string{"linux": "all"}, nil)
			return err
		},
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(updates))
	for _, update := range updates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- update()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	got := getDeviceConfig(t, first)
	if got.TrafficModes["windows"] != "all" || got.TrafficModes["macos"] != "all_plus_exclusions" ||
		got.TrafficModes["linux"] != "all" {
		t.Fatalf("merged traffic modes = %+v", got.TrafficModes)
	}
	if list := got.TrafficExclusions["macos"]; len(list) != 1 ||
		list[0] != (trafficExclusion{Type: "host", Value: "direct.example"}) {
		t.Fatalf("merged macOS exclusions = %+v", list)
	}
	var revision int64
	if err := firstDB.db.QueryRowContext(ctx,
		`SELECT revision FROM demo.device_routing_configs WHERE tenant_id = $1`, tenantID).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if revision != 3 {
		t.Fatalf("routing config revision=%d, want 3", revision)
	}
}
