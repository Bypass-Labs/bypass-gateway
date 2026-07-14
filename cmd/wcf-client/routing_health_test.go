package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRoutingCoverageNeverReportsForeignPACAsReady(t *testing.T) {
	for _, tc := range []struct {
		name        string
		observation routingObservation
		state       routingCoverageState
		ready       bool
		partial     bool
	}{
		{
			name: "ready", observation: routingObservation{
				Targets: 1, OwnedEnabled: 1, EnvironmentHTTP: true, EnvironmentHTTPS: true,
			}, state: routingStateReady, ready: true,
		},
		{
			name: "foreign blocked", observation: routingObservation{Targets: 1, ForeignPACs: 1},
			state: routingStateDeploymentBlocked,
		},
		{
			name: "foreign with environment is partial", observation: routingObservation{
				Targets: 1, ForeignPACs: 1, EnvironmentHTTPS: true,
			}, state: routingStatePartial, partial: true,
		},
		{
			name: "browser only is partial", observation: routingObservation{Targets: 1, OwnedEnabled: 1},
			state: routingStatePartial, partial: true,
		},
		{
			name: "inspection error", observation: routingObservation{InspectionError: errors.New("denied")},
			state: routingStateError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			health := classifyRoutingCoverage(tc.observation)
			if health.State != tc.state || health.Ready != tc.ready || health.Partial != tc.partial {
				t.Fatalf("routing health = %+v", health)
			}
			if tc.observation.ForeignPACs > 0 && health.Ready {
				t.Fatal("foreign PAC was reported as ready")
			}
		})
	}
}

func TestPACOwnershipRequiresExactLoopbackEndpoint(t *testing.T) {
	for _, candidate := range []string{
		"http://127.0.0.1:8401/proxy.pac",
		"http://localhost:8401/proxy.pac",
		"http://[::1]:8401/proxy.pac",
	} {
		if !isOwnedPACURL(candidate, "") {
			t.Errorf("owned PAC %q was rejected", candidate)
		}
	}
	for _, candidate := range []string{
		"https://enterprise.example/proxy.pac",
		"http://enterprise.example/proxy.pac",
		"http://127.0.0.1:8401/not-proxy.pac",
		"http://127.0.0.1:8401/proxy.pac?next=enterprise",
		"http://user@127.0.0.1:8401/proxy.pac",
	} {
		if isOwnedPACURL(candidate, "") {
			t.Errorf("foreign PAC %q was treated as WCF-owned", candidate)
		}
	}
	if isOwnedPACURL("http://127.0.0.1:9999/proxy.pac", "127.0.0.1:8401") {
		t.Fatal("PAC on another local endpoint matched the active dashboard")
	}
}

func TestForeignPACErrorsAndLogsCannotExposePACURLs(t *testing.T) {
	err := foreignPACSetupError()
	if strings.Contains(err.Error(), "://") {
		t.Fatalf("foreign PAC error exposed a URL: %q", err)
	}
	for _, path := range []string{"proxyenv_windows.go", "proxyenv_darwin.go"} {
		source, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, forbidden := range []string{`"url", existing`, `"url", url`, `"pac", pacURL`} {
			if strings.Contains(string(source), forbidden) {
				t.Errorf("%s logs a raw PAC URL via %s", path, forbidden)
			}
		}
	}
}
