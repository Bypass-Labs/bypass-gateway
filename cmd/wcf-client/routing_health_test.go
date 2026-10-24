package main

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestVersionedPACOwnershipIsDarwinOnlyAndCanonical(t *testing.T) {
	base := "http://127.0.0.1:8401/proxy.pac"
	version := base + "?v=" + strings.Repeat("a", 64)
	for _, dashboardAddr := range []string{"", "127.0.0.1:8401"} {
		if got := isOwnedPACURL(version, dashboardAddr); got != (runtime.GOOS == "darwin") {
			t.Fatalf("versioned PAC ownership on %s = %v", runtime.GOOS, got)
		}
		for _, bad := range []string{base + "?", base + "?v=" + strings.Repeat("A", 64), version + "&next=1", base + "?v=" + strings.Repeat("%61", 64)} {
			if isOwnedPACURL(bad, dashboardAddr) {
				t.Fatalf("accepted noncanonical PAC revision %q", bad)
			}
		}
	}
	if isOwnedPACURL(version, "127.0.0.1:9401") {
		t.Fatal("accepted foreign versioned PAC port")
	}
}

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
			name: "foreign manual proxy is blocked", observation: routingObservation{
				Targets: 1, ForeignManualProxies: 1,
			}, state: routingStateDeploymentBlocked,
		},
		{
			name: "foreign environment with owned PAC is partial", observation: routingObservation{
				Targets: 1, OwnedEnabled: 1, ForeignEnvironmentValues: 1,
			}, state: routingStatePartial, partial: true,
		},
		{
			name: "retained WCF environment residue is partial", observation: routingObservation{
				Targets: 1, ForeignEnvironmentValues: 1, RetainedWCFEnvironmentValues: 1,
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

func TestWindowsRoutingOwnershipClassifiersAreExact(t *testing.T) {
	const proxyAddr = "127.0.0.1:8400"
	for _, value := range []string{proxyAddr, "http://" + proxyAddr} {
		if !isOwnedManualProxy(value, proxyAddr) {
			t.Errorf("manual proxy %q was not recognized as WCF-owned", value)
		}
	}
	for _, value := range []string{"127.0.0.1:8888", "https://127.0.0.1:8400", "http=127.0.0.1:8400"} {
		if isOwnedManualProxy(value, proxyAddr) {
			t.Errorf("foreign manual proxy %q was treated as WCF-owned", value)
		}
	}
	for _, tc := range []struct {
		name           string
		enabled        bool
		server         string
		owned, foreign bool
	}{
		{name: "enabled WCF", enabled: true, server: proxyAddr, owned: true},
		{name: "enabled foreign", enabled: true, server: "127.0.0.1:8888", foreign: true},
		{name: "disabled WCF is preserved", server: proxyAddr},
		{name: "disabled foreign is preserved", server: "127.0.0.1:8888"},
		{name: "enabled empty is inert", enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owned, foreign := manualProxyOwnership(tc.enabled, tc.server, proxyAddr)
			if owned != tc.owned || foreign != tc.foreign {
				t.Fatalf("ownership = (%t, %t), want (%t, %t)", owned, foreign, tc.owned, tc.foreign)
			}
		})
	}
	if registryEnvironmentValueConflicts("", "wanted") {
		t.Fatal("empty registry value was treated as a conflict")
	}
	if registryEnvironmentValueConflicts("WANTED", "wanted") {
		t.Fatal("owned registry value was treated as a conflict")
	}
	if !registryEnvironmentValueConflicts("foreign", "wanted") {
		t.Fatal("foreign registry value was not treated as a conflict")
	}

	for _, err := range []error{foreignManualProxySetupError(), foreignEnvironmentSetupError("HTTP_PROXY")} {
		var setupErr *systemProxySetupError
		if !errors.As(err, &setupErr) || setupErr.State != routingStateDeploymentBlocked {
			t.Fatalf("error is not a typed deployment block: %T %v", err, err)
		}
		if strings.Contains(err.Error(), "127.0.0.1") {
			t.Fatalf("deployment block exposed an existing proxy value: %q", err)
		}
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
