package main

import "testing"

func TestGatewayRebrandDefaultPreservesEnrollmentOrigins(t *testing.T) {
	for _, gateway := range []string{"", "https://gateway.webcook.app", "https://gateway.bypasslabs.ai", "https://tenant.example"} {
		cfg := &Config{GatewayURL: gateway, TenantURL: "https://enrolled.example", AppID: "existing-app", AuthToken: "existing-token"}
		cfg.ApplyDefaults()
		want := gateway
		if want == "" {
			want = "https://gateway.webcook.app"
		}
		if cfg.GatewayURL != want || cfg.TenantURL != "https://enrolled.example" || cfg.AppID != "existing-app" || cfg.AuthToken != "existing-token" {
			t.Fatalf("defaults rewrote enrollment for %q", gateway)
		}
	}
}
