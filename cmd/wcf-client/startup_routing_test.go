package main

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestActivateStartupRoutingInstallsMissingTrustBeforeRouting(t *testing.T) {
	trusted := false
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return trusted },
		func(string) error {
			calls = append(calls, "install-trust")
			trusted = true
			return nil
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err != nil || !reflect.DeepEqual(calls, []string{"install-trust", "set-routing"}) {
		t.Fatalf("startup activation calls=%v err=%v", calls, err)
	}
}

func TestActivateStartupRoutingDoesNotRouteWhenTrustRepairFails(t *testing.T) {
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return false },
		func(string) error {
			calls = append(calls, "install-trust")
			return errors.New("administrator approval canceled")
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err == nil || !reflect.DeepEqual(calls, []string{"install-trust"}) {
		t.Fatalf("unsafe startup activation calls=%v err=%v", calls, err)
	}
}

func TestActivateStartupRoutingRechecksTrustBeforeRouting(t *testing.T) {
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return false },
		func(string) error {
			calls = append(calls, "install-trust")
			return nil
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err == nil || !reflect.DeepEqual(calls, []string{"install-trust"}) {
		t.Fatalf("unverified trust activated routing: calls=%v err=%v", calls, err)
	}
}

func TestDashboardStartupRoutingSerializesTrustMutation(t *testing.T) {
	trusted := false
	installStarted := make(chan struct{})
	releaseInstall := make(chan struct{})
	dashboard := &Dashboard{routingHooks: &dashboardRoutingHooks{
		isTrusted: func(string) bool { return trusted },
		installTrust: func(string) error {
			close(installStarted)
			<-releaseInstall
			trusted = true
			return nil
		},
		setProxy:     func(string, string, string) error { return nil },
		cleanupTrust: func() bool { return false },
	}}

	errCh := make(chan error, 1)
	go func() {
		errCh <- dashboard.activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem")
	}()

	select {
	case <-installStarted:
	case <-time.After(time.Second):
		t.Fatal("startup trust installation did not begin")
	}
	status := dashboard.routingStatusSnapshot()
	if !status.Busy || status.Operation != "activating_startup_routing" {
		t.Fatalf("startup routing status = %+v, want serialized busy operation", status)
	}
	if dashboard.beginRoutingOperation("dashboard_enable") {
		dashboard.finishRoutingOperation()
		t.Fatal("dashboard mutation acquired the startup routing lock")
	}

	close(releaseInstall)
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("startup routing failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("startup routing did not finish")
	}
	if status := dashboard.routingStatusSnapshot(); status.Busy || status.Operation != "" || status.TrustCleanupRequired {
		t.Fatalf("completed startup routing status = %+v", status)
	}
}
